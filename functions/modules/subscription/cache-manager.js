import {
    getCache,
    getFallbackCache,
    triggerBackgroundRefresh,
    createCacheHeaders,
    isLikelyPartialAggregateNodeList,
    isSuspiciousNodeCountDrop,
    countRealProxyLines,
} from '../../services/node-cache-service.js';

const refreshDebounce = new Map();
const DEBOUNCE_TIME = 10000;

function countLineNodes(nodes) {
    return String(nodes || '')
        .split('\n')
        .filter((line) => line.trim()).length;
}

function countCachedNodes(cachedData) {
    const declaredCount = Number(cachedData?.nodeCount);
    if (Number.isFinite(declaredCount)) return declaredCount;
    return countLineNodes(cachedData?.nodes);
}

function hasUsableCachedNodes(cachedData) {
    return Boolean(String(cachedData?.nodes || '').trim()) && countCachedNodes(cachedData) > 0;
}

function isCacheFarBelowExpected(cachedData, expectedNodeCount) {
    const expected = Number(expectedNodeCount);
    if (!Number.isFinite(expected) || expected < 10) return false;
    const cached = countCachedNodes(cachedData);
    return cached / expected < 0.3;
}

export function isCacheCompatibleWithSources(
    cachedData,
    activeSourceKeys = null,
    hasExpiredFilteredSubs = false
) {
    if (!cachedData) return false;
    if (Array.isArray(activeSourceKeys)) {
        if (Array.isArray(cachedData.sourceKeys)) {
            return (
                cachedData.sourceKeys.length === activeSourceKeys.length &&
                cachedData.sourceKeys.every((key, index) => key === activeSourceKeys[index])
            );
        }
        return !hasExpiredFilteredSubs;
    }
    return !hasExpiredFilteredSubs;
}

function isUsableCacheEntry(
    cachedData,
    expectedNodeCount,
    activeSourceKeys,
    hasExpiredFilteredSubs,
    cacheKey = ''
) {
    if (!cachedData || !hasUsableCachedNodes(cachedData)) {
        return false;
    }

    if (!isCacheCompatibleWithSources(cachedData, activeSourceKeys, hasExpiredFilteredSubs)) {
        return false;
    }

    const cacheLooksIncomplete =
        isCacheFarBelowExpected(cachedData, expectedNodeCount) ||
        isLikelyPartialAggregateNodeList(cachedData.nodes);

    if (cacheLooksIncomplete) {
        console.warn(
            `[Cache] Ignoring incomplete cache ${cacheKey} (${countCachedNodes(cachedData)} cached vs ${expectedNodeCount} expected nodes)`
        );
        return false;
    }

    return true;
}

function populateCachedStats(context, cachedNodeCount, targetMisubsCount) {
    if (!context) return;
    context.generationStats = {
        totalNodes: cachedNodeCount,
        sourceCount: targetMisubsCount,
        successCount: cachedNodeCount,
        failCount: 0,
        duration: 0,
    };
}

export async function resolveNodeListWithCache({
    storageAdapter,
    cacheKey,
    forceRefresh,
    skipCache = false,
    refreshNodes,
    context,
    targetMisubsCount,
    expectedNodeCount = 0,
    activeSourceKeys = null,
    hasExpiredFilteredSubs = false,
}) {
    if (skipCache) {
        const combinedNodeList = await refreshNodes(false);
        return {
            combinedNodeList,
            cacheHeaders: createCacheHeaders('BYPASS', countLineNodes(combinedNodeList)),
            cacheStatus: 'bypass',
            usedFallback: false,
        };
    }

    const { data: cachedData, status: cacheStatus } = forceRefresh
        ? { data: null, status: 'miss' }
        : await getCache(storageAdapter, cacheKey);

    let combinedNodeList;
    let cacheHeaders = {};
    const canUseCachedData = isUsableCacheEntry(
        cachedData,
        expectedNodeCount,
        activeSourceKeys,
        hasExpiredFilteredSubs,
        cacheKey
    );

    if (cacheStatus === 'fresh' && canUseCachedData) {
        const cachedNodeCount = countCachedNodes(cachedData);
        combinedNodeList = cachedData.nodes;
        cacheHeaders = createCacheHeaders('HIT', cachedNodeCount);
        populateCachedStats(context, cachedNodeCount, targetMisubsCount);
        return { combinedNodeList, cacheHeaders, cacheStatus, usedFallback: false };
    }

    if ((cacheStatus === 'stale' || cacheStatus === 'expired') && canUseCachedData) {
        const cachedNodeCount = countCachedNodes(cachedData);
        combinedNodeList = cachedData.nodes;
        cacheHeaders = createCacheHeaders('REFRESHING', cachedNodeCount);

        const lastRun = refreshDebounce.get(cacheKey);
        if (!lastRun || Date.now() - lastRun > DEBOUNCE_TIME) {
            refreshDebounce.set(cacheKey, Date.now());
            triggerBackgroundRefresh(context, () => refreshNodes(true));
        }

        populateCachedStats(context, cachedNodeCount, targetMisubsCount);
        return { combinedNodeList, cacheHeaders, cacheStatus, usedFallback: false };
    }

    // 同步刷新前先读取受保护的最近可用缓存，用于上游全部失败/超时/异常缩水时兜底
    const rawFallback =
        forceRefresh || cacheStatus === 'miss'
            ? await getFallbackCache(storageAdapter, cacheKey)
            : null;
    const fallbackCandidate = isUsableCacheEntry(
        rawFallback,
        expectedNodeCount,
        activeSourceKeys,
        hasExpiredFilteredSubs,
        cacheKey
    )
        ? rawFallback
        : null;

    const getFallbackStatus = () =>
        !forceRefresh && cacheStatus === 'miss' ? 'STALE-FALLBACK' : 'ERROR-FALLBACK';

    let freshNodes;
    try {
        freshNodes = await refreshNodes(false);
    } catch (error) {
        if (fallbackCandidate) {
            const fallbackCount = countCachedNodes(fallbackCandidate);
            const fallbackStatus = getFallbackStatus();
            console.warn(
                `[Cache] Refresh failed (${error?.message || error}), serving preserved ${fallbackStatus} cache for ${cacheKey} (${fallbackCount} nodes)`
            );
            populateCachedStats(context, fallbackCount, targetMisubsCount);
            return {
                combinedNodeList: fallbackCandidate.nodes,
                cacheHeaders: createCacheHeaders(fallbackStatus, fallbackCount),
                cacheStatus: fallbackStatus.toLowerCase(),
                usedFallback: true,
            };
        }
        throw error;
    }

    const stats = context?.generationStats;
    const allHttpUpstreamsFailed = Boolean(
        stats?.sourceCount > 0 && stats?.upstreamSuccessCount === 0
    );
    const freshNodeCount = countLineNodes(freshNodes);
    const freshRealNodeCount = countRealProxyLines(freshNodes);
    const fallbackNodeCount = fallbackCandidate ? countCachedNodes(fallbackCandidate) : 0;
    const fallbackHasRealNodes = fallbackCandidate
        ? countRealProxyLines(fallbackCandidate.nodes) > 0
        : false;

    const shouldUseFallback =
        Boolean(fallbackCandidate) &&
        (allHttpUpstreamsFailed ||
            freshNodeCount === 0 ||
            (fallbackHasRealNodes && freshRealNodeCount === 0) ||
            isLikelyPartialAggregateNodeList(freshNodes) ||
            isSuspiciousNodeCountDrop(fallbackNodeCount, freshNodeCount));

    if (shouldUseFallback) {
        const fallbackStatus = getFallbackStatus();
        console.warn(
            `[Cache] Upstream refresh unusable for ${cacheKey} (sources=${stats?.sourceCount ?? '?'}, upstreamSuccess=${stats?.upstreamSuccessCount ?? '?'}, fresh=${freshNodeCount}), serving ${fallbackStatus} (${fallbackNodeCount} nodes)`
        );
        populateCachedStats(context, fallbackNodeCount, targetMisubsCount);
        return {
            combinedNodeList: fallbackCandidate.nodes,
            cacheHeaders: createCacheHeaders(fallbackStatus, fallbackNodeCount),
            cacheStatus: fallbackStatus.toLowerCase(),
            usedFallback: true,
        };
    }

    combinedNodeList = freshNodes;
    cacheHeaders = createCacheHeaders('MISS', freshNodeCount);

    return { combinedNodeList, cacheHeaders, cacheStatus, usedFallback: false };
}
