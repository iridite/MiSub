import { describe, it, expect, vi } from 'vitest';
import { resolveNodeListWithCache } from '../../functions/modules/subscription/cache-manager.js';
import { getCacheConfig } from '../../functions/services/node-cache-service.js';

function createStorage(cachedData) {
    return {
        get: vi.fn().mockResolvedValue(cachedData),
    };
}

describe('resolveNodeListWithCache', () => {
    it('returns a fresh non-empty cache without refreshing', async () => {
        const refreshNodes = vi.fn().mockResolvedValue('trojan://password@1.2.3.5:443#JP-01');
        const context = {};

        const result = await resolveNodeListWithCache({
            storageAdapter: createStorage({
                nodes: 'trojan://password@1.2.3.4:443#HK-01',
                timestamp: Date.now(),
                nodeCount: 1,
                sources: ['airport'],
            }),
            cacheKey: 'node_cache_token_test',
            forceRefresh: false,
            refreshNodes,
            context,
            targetMisubsCount: 1,
        });

        expect(result.combinedNodeList).toBe('trojan://password@1.2.3.4:443#HK-01');
        expect(result.cacheHeaders['X-Cache-Status']).toBe('HIT');
        expect(result.cacheHeaders['X-Node-Count']).toBe('1');
        expect(refreshNodes).not.toHaveBeenCalled();
        expect(context.generationStats.totalNodes).toBe(1);
    });

    it('refreshes synchronously when a fresh cache contains zero nodes', async () => {
        const refreshNodes = vi.fn().mockResolvedValue('trojan://password@1.2.3.4:443#HK-01');

        const result = await resolveNodeListWithCache({
            storageAdapter: createStorage({
                nodes: '',
                timestamp: Date.now(),
                nodeCount: 0,
                sources: ['airport'],
            }),
            cacheKey: 'node_cache_token_test',
            forceRefresh: false,
            refreshNodes,
            context: {},
            targetMisubsCount: 1,
        });

        expect(result.combinedNodeList).toBe('trojan://password@1.2.3.4:443#HK-01');
        expect(result.cacheHeaders['X-Cache-Status']).toBe('MISS');
        expect(result.cacheHeaders['X-Node-Count']).toBe('1');
        expect(refreshNodes).toHaveBeenCalledTimes(1);
        expect(refreshNodes).toHaveBeenCalledWith(false);
    });

    it('ignores a fresh aggregate cache that is far below the known subscription node count', async () => {
        const refreshNodes = vi.fn().mockResolvedValue('trojan://fresh@example.com:443#Fresh');

        const result = await resolveNodeListWithCache({
            storageAdapter: createStorage({
                nodes: 'trojan://cached@example.com:443#Cached\n',
                timestamp: Date.now(),
                nodeCount: 2,
                sources: ['airport'],
            }),
            cacheKey: 'node_cache_token_test',
            forceRefresh: false,
            refreshNodes,
            context: {},
            targetMisubsCount: 1,
            expectedNodeCount: 156,
        });

        expect(result.combinedNodeList).toBe('trojan://fresh@example.com:443#Fresh');
        expect(result.cacheHeaders['X-Cache-Status']).toBe('MISS');
        expect(refreshNodes).toHaveBeenCalledWith(false);
    });

    it('ignores the known partial-result signature even when no expected node count is available', async () => {
        const refreshNodes = vi.fn().mockResolvedValue('trojan://fresh@example.com:443#Fresh');
        const partialNodes =
            [
                'trojan://00000000-0000-0000-0000-000000000000@127.0.0.1:443#%E6%B5%81%E9%87%8F%E5%89%A9%E4%BD%99',
                'vless://11111111-1111-1111-1111-111111111111@example.com:443#11111111-1111-1111-1111-111111111111',
            ].join('\n') + '\n';

        const result = await resolveNodeListWithCache({
            storageAdapter: createStorage({
                nodes: partialNodes,
                timestamp: Date.now(),
                nodeCount: 2,
                sources: ['airport'],
            }),
            cacheKey: 'node_cache_token_test',
            forceRefresh: false,
            refreshNodes,
            context: {},
            targetMisubsCount: 1,
        });

        expect(result.combinedNodeList).toBe('trojan://fresh@example.com:443#Fresh');
        expect(result.cacheHeaders['X-Cache-Status']).toBe('MISS');
        expect(refreshNodes).toHaveBeenCalledWith(false);
    });

    it('serves STALE-FALLBACK when cache is past MAX_AGE and all HTTP upstreams fail', async () => {
        const { MAX_AGE } = getCacheConfig();
        const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
        const context = {};
        const refreshNodes = vi.fn(async () => {
            context.generationStats = {
                totalNodes: 1,
                sourceCount: 1,
                successCount: 0,
                failCount: 1,
                upstreamSuccessCount: 0,
            };
            return 'trojan://00000000-0000-0000-0000-000000000000@127.0.0.1:443#Traffic\n';
        });

        try {
            const result = await resolveNodeListWithCache({
                storageAdapter: createStorage({
                    nodes: 'trojan://cached@example.com:443#Cached\n',
                    timestamp: Date.now() - (MAX_AGE + 60 * 60 * 1000),
                    nodeCount: 1,
                    sources: ['airport'],
                    sourceKeys: ['sub-a'],
                }),
                cacheKey: 'node_cache_token_test',
                forceRefresh: false,
                refreshNodes,
                context,
                targetMisubsCount: 1,
                activeSourceKeys: ['sub-a'],
            });

            expect(result.combinedNodeList).toBe('trojan://cached@example.com:443#Cached\n');
            expect(result.cacheHeaders['X-Cache-Status']).toBe('STALE-FALLBACK');
            expect(result.usedFallback).toBe(true);
            expect(refreshNodes).toHaveBeenCalledWith(false);
        } finally {
            warnSpy.mockRestore();
        }
    });

    it('serves ERROR-FALLBACK when forceRefresh fails or throws with preserved cache', async () => {
        const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
        const refreshNodes = vi.fn().mockRejectedValue(new Error('Upstream timeout'));

        try {
            const result = await resolveNodeListWithCache({
                storageAdapter: createStorage({
                    nodes: 'trojan://cached@example.com:443#Cached\n',
                    timestamp: Date.now(),
                    nodeCount: 1,
                    sources: ['airport'],
                    sourceKeys: ['sub-a'],
                }),
                cacheKey: 'node_cache_token_test',
                forceRefresh: true,
                refreshNodes,
                context: {},
                targetMisubsCount: 1,
                activeSourceKeys: ['sub-a'],
            });

            expect(result.combinedNodeList).toBe('trojan://cached@example.com:443#Cached\n');
            expect(result.cacheHeaders['X-Cache-Status']).toBe('ERROR-FALLBACK');
            expect(result.usedFallback).toBe(true);
        } finally {
            warnSpy.mockRestore();
        }
    });

    it('refuses stale or fallback cache when expired subscriptions changed active sources', async () => {
        const refreshNodes = vi.fn().mockResolvedValue('trojan://active@example.com:443#Active\n');

        const result = await resolveNodeListWithCache({
            storageAdapter: createStorage({
                nodes: 'trojan://expired@example.com:443#ExpiredSub\ntrojan://active@example.com:443#Active\n',
                timestamp: Date.now(),
                nodeCount: 2,
                sources: ['expired-sub', 'active-sub'],
                sourceKeys: ['sub-expired', 'sub-active'],
            }),
            cacheKey: 'node_cache_token_test',
            forceRefresh: false,
            refreshNodes,
            context: {},
            targetMisubsCount: 1,
            activeSourceKeys: ['sub-active'],
            hasExpiredFilteredSubs: true,
        });

        expect(result.combinedNodeList).toBe('trojan://active@example.com:443#Active\n');
        expect(result.cacheHeaders['X-Cache-Status']).toBe('MISS');
        expect(result.usedFallback).toBe(false);
        expect(refreshNodes).toHaveBeenCalledWith(false);
    });
});
