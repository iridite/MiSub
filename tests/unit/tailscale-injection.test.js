import { describe, expect, it, vi } from 'vitest';
import yaml from 'js-yaml';
import {
    DEFAULT_MOBILE_HOSTNAME,
    DESKTOP_TAILSCALE_DIRECT_RULE,
    MOBILE_TAILSCALE_RULES,
    TAILSCALE_PROXY_NAME,
    applyTailscaleInjection,
    resolveTailscaleOptions,
    stripTailscaleQueryParams,
} from '../../functions/modules/subscription/tailscale-injection.js';
import { renderClashFromIniTemplate } from '../../functions/modules/subscription/template-pipeline.js';
import { generateBuiltinClashConfig } from '../../functions/modules/subscription/builtin-clash-generator.js';
import {
    buildExternalSubconverterUrl,
    handleMisubRequest,
} from '../../functions/modules/subscription/main-handler.js';

const TEST_PROFILE_TOKEN = 'priv-profile-token';
const TEST_MY_TOKEN = 'default-sub-token';
const TEST_ACCESS_TOKEN = 'my-private-ts-entry';
const TEST_AUTH_KEY = 'tskey-auth-fake-test-secret-key';

const sampleProxies = [
    {
        name: '🇭🇰 香港 1',
        type: 'vless',
        server: 'cdn.hk1.bilibiliimg.com',
        port: 37123,
        uuid: '11111111-1111-4111-8111-111111111111',
        tls: true,
        udp: true,
    },
    {
        name: '🇯🇵 日本 1',
        type: 'vless',
        server: 'cdn.jp1.bilibiliimg.com',
        port: 37123,
        uuid: '22222222-2222-4222-8222-222222222222',
        tls: true,
        udp: true,
    },
];

const sampleIniTemplate = [
    '[custom]',
    'ruleset=DIRECT,https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/private.mrs',
    'ruleset=🤖 人工智能,https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/google.mrs',
    'ruleset=🐟 兜底,[]FINAL',
    '',
    'custom_proxy_group=🚀 节点选择`select`[]♻️ 自动选择`[]DIRECT',
    'custom_proxy_group=🤖 人工智能`select`[]🇯🇵 日本节点`[]🚀 节点选择',
    'custom_proxy_group=♻️ 自动选择`url-test`^(?!.*(到期|剩余|官网)).*$``https://cp.cloudflare.com/generate_204`300,,50',
    'custom_proxy_group=🇯🇵 日本节点`fallback`.*(日本).*`https://cp.cloudflare.com/generate_204`300',
    'custom_proxy_group=🐟 兜底`select`[]🚀 节点选择`[]DIRECT',
].join('\n');

const sampleNodesText =
    'ss://YWVzLTEyOC1nY206ZXhhbXBsZQ==@hk1.example.com:443#%E9%A6%99%E6%B8%AF%201\n' +
    'ss://YWVzLTEyOC1nY206ZXhhbXBsZQ==@jp1.example.com:443#%E6%97%A5%E6%9C%AC%201';

describe('Tailscale injection security & access control', () => {
    const privateMobileProfile = {
        id: 'prof-mobile-1',
        name: '万人骑-移动',
        enabled: true,
        isPublic: false,
    };
    const privateDesktopProfile = {
        id: 'prof-desktop-1',
        name: '万人骑',
        enabled: true,
        isPublic: false,
    };
    const publicProfile = {
        id: 'prof-public-1',
        name: 'Public Demo',
        enabled: true,
        isPublic: true,
    };

    it('rejects mobile injection on standard profileToken when ts_key is missing or mismatched', () => {
        const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
        try {
            const withoutKey = resolveTailscaleOptions({
                searchParams: new URLSearchParams('ts=mobile&ts_host=iphone'),
                targetFormat: 'clash',
                currentProfile: privateMobileProfile,
                token: TEST_PROFILE_TOKEN,
                config: { profileToken: TEST_PROFILE_TOKEN },
                env: {
                    TAILSCALE_ACCESS_TOKEN: TEST_ACCESS_TOKEN,
                    TAILSCALE_AUTH_KEY: TEST_AUTH_KEY,
                },
            });
            expect(withoutKey).toEqual({ enabled: false, mode: null });

            const wrongKey = resolveTailscaleOptions({
                searchParams: new URLSearchParams('ts=mobile&ts_key=wrong-guess'),
                targetFormat: 'clash',
                currentProfile: privateMobileProfile,
                token: TEST_PROFILE_TOKEN,
                config: { profileToken: TEST_PROFILE_TOKEN },
                env: {
                    TAILSCALE_ACCESS_TOKEN: TEST_ACCESS_TOKEN,
                    TAILSCALE_AUTH_KEY: TEST_AUTH_KEY,
                },
            });
            expect(wrongKey).toEqual({ enabled: false, mode: null });
            expect(warnSpy).toHaveBeenCalled();
            for (const call of warnSpy.mock.calls) {
                expect(call.join(' ')).not.toContain(TEST_AUTH_KEY);
                expect(call.join(' ')).not.toContain(TEST_ACCESS_TOKEN);
            }
        } finally {
            warnSpy.mockRestore();
        }
    });

    it('supports short private entry token path without extra query parameters and infers mobile vs desktop cleanly', () => {
        const mobileResolved = resolveTailscaleOptions({
            searchParams: new URLSearchParams(''),
            userAgent: 'Stash/5.0',
            targetFormat: 'clash',
            currentProfile: privateMobileProfile,
            token: TEST_ACCESS_TOKEN,
            config: { profileToken: TEST_PROFILE_TOKEN },
            env: {
                TAILSCALE_ACCESS_TOKEN: TEST_ACCESS_TOKEN,
                TAILSCALE_AUTH_KEY: TEST_AUTH_KEY,
            },
        });
        expect(mobileResolved).toEqual({
            enabled: true,
            mode: 'mobile',
            hostname: DEFAULT_MOBILE_HOSTNAME,
            authKey: TEST_AUTH_KEY,
        });

        const desktopResolved = resolveTailscaleOptions({
            searchParams: new URLSearchParams(''),
            userAgent: 'clash.meta/1.19.31',
            targetFormat: 'clash',
            currentProfile: privateDesktopProfile,
            token: TEST_ACCESS_TOKEN,
            config: { profileToken: TEST_PROFILE_TOKEN },
            env: {
                TAILSCALE_ACCESS_TOKEN: TEST_ACCESS_TOKEN,
                TAILSCALE_AUTH_KEY: TEST_AUTH_KEY,
            },
        });
        expect(desktopResolved).toEqual({
            enabled: true,
            mode: 'desktop',
        });
    });

    it('rejects both mobile and desktop injection on public profiles or default/non-profile requests', () => {
        const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
        try {
            const onPublic = resolveTailscaleOptions({
                searchParams: new URLSearchParams(`ts=mobile&ts_key=${TEST_ACCESS_TOKEN}`),
                targetFormat: 'clash',
                currentProfile: publicProfile,
                token: TEST_ACCESS_TOKEN,
                config: { profileToken: TEST_PROFILE_TOKEN },
                env: {
                    TAILSCALE_ACCESS_TOKEN: TEST_ACCESS_TOKEN,
                    TAILSCALE_AUTH_KEY: TEST_AUTH_KEY,
                },
            });
            expect(onPublic.enabled).toBe(false);

            const onDefaultAggregate = resolveTailscaleOptions({
                searchParams: new URLSearchParams(`ts=mobile&ts_key=${TEST_ACCESS_TOKEN}`),
                targetFormat: 'clash',
                currentProfile: null,
                token: TEST_MY_TOKEN,
                config: { profileToken: TEST_PROFILE_TOKEN, mytoken: TEST_MY_TOKEN },
                env: {
                    TAILSCALE_ACCESS_TOKEN: TEST_ACCESS_TOKEN,
                    TAILSCALE_AUTH_KEY: TEST_AUTH_KEY,
                },
            });
            expect(onDefaultAggregate.enabled).toBe(false);
        } finally {
            warnSpy.mockRestore();
        }
    });

    it('skips mobile injection cleanly when TAILSCALE_AUTH_KEY is missing, unless interactive mode is explicitly configured', () => {
        const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
        try {
            const missingAuthKey = resolveTailscaleOptions({
                searchParams: new URLSearchParams(''),
                userAgent: 'Stash/5.0',
                targetFormat: 'clash',
                currentProfile: privateMobileProfile,
                token: TEST_ACCESS_TOKEN,
                config: { profileToken: TEST_PROFILE_TOKEN },
                env: { TAILSCALE_ACCESS_TOKEN: TEST_ACCESS_TOKEN },
            });
            expect(missingAuthKey).toEqual({ enabled: false, mode: null });

            const interactiveEnv = resolveTailscaleOptions({
                searchParams: new URLSearchParams(''),
                userAgent: 'Stash/5.0',
                targetFormat: 'clash',
                currentProfile: privateMobileProfile,
                token: TEST_ACCESS_TOKEN,
                config: { profileToken: TEST_PROFILE_TOKEN },
                env: {
                    TAILSCALE_ACCESS_TOKEN: TEST_ACCESS_TOKEN,
                    TAILSCALE_AUTH_MODE: 'interactive',
                },
            });
            expect(interactiveEnv).toEqual({
                enabled: true,
                mode: 'mobile',
                hostname: DEFAULT_MOBILE_HOSTNAME,
                authKey: '',
            });
        } finally {
            warnSpy.mockRestore();
        }
    });

    it('sanitizes ts_host and strips sensitive Tailscale entry tokens from external subconverter URLs', () => {
        const res = resolveTailscaleOptions({
            searchParams: new URLSearchParams('ts_host=evil\ninject'),
            userAgent: 'Stash/5.0',
            targetFormat: 'clash',
            currentProfile: privateMobileProfile,
            token: TEST_ACCESS_TOKEN,
            config: { profileToken: TEST_PROFILE_TOKEN },
            env: {
                TAILSCALE_ACCESS_TOKEN: TEST_ACCESS_TOKEN,
                TAILSCALE_AUTH_KEY: TEST_AUTH_KEY,
            },
        });
        expect(res.hostname).toBe(DEFAULT_MOBILE_HOSTNAME);

        const cleaned = stripTailscaleQueryParams(
            `https://misub.example.com/${TEST_ACCESS_TOKEN}/prof1?ts=mobile&ts_key=${TEST_ACCESS_TOKEN}&ts_host=iphone&clash=1`,
            { replaceToken: TEST_ACCESS_TOKEN, profileToken: TEST_PROFILE_TOKEN }
        );
        expect(cleaned).not.toContain(TEST_ACCESS_TOKEN);
        expect(cleaned).toContain(`/${TEST_PROFILE_TOKEN}/prof1`);
        expect(cleaned).toContain('clash=1');

        const extUrl = buildExternalSubconverterUrl({
            backend: 'https://sub.example.com',
            targetFormat: 'clash',
            requestUrl: stripTailscaleQueryParams(
                `https://misub.example.com/${TEST_ACCESS_TOKEN}/prof1?ts_key=${TEST_ACCESS_TOKEN}`,
                { replaceToken: TEST_ACCESS_TOKEN, profileToken: TEST_PROFILE_TOKEN }
            ),
        });
        expect(extUrl).not.toContain(TEST_ACCESS_TOKEN);
    });
});

describe('Tailscale mode A (mobile) & mode B (desktop) Clash generation', () => {
    it('mode A (Mihomo/CMFA/FlClash): injects Tailnet with full fields, tops rules, removes 100.64 DIRECT, and isolates proxy-groups', () => {
        const yamlStr = renderClashFromIniTemplate(sampleIniTemplate, {
            proxies: sampleProxies,
            ruleLevel: 'none',
            isMeta: true,
            isStash: false,
            tailscale: {
                enabled: true,
                mode: 'mobile',
                authKey: TEST_AUTH_KEY,
                hostname: 'android-phone',
            },
        });
        const parsed = yaml.load(yamlStr);

        const tailnet = parsed.proxies.find((p) => p.name === TAILSCALE_PROXY_NAME);
        expect(tailnet).toEqual({
            name: 'Tailnet',
            type: 'tailscale',
            'auth-key': TEST_AUTH_KEY,
            hostname: 'android-phone',
            udp: true,
            'accept-routes': true,
            ephemeral: false,
        });

        expect(parsed.rules.slice(0, 2)).toEqual(MOBILE_TAILSCALE_RULES);
        expect(parsed.rules).not.toContain(DESKTOP_TAILSCALE_DIRECT_RULE);
        expect(parsed.rules.at(-1)).toBe('MATCH,🐟 兜底');

        for (const group of parsed['proxy-groups']) {
            expect(group.proxies || []).not.toContain(TAILSCALE_PROXY_NAME);
        }
    });

    it('mode A (iOS Stash): omits accept-routes and ephemeral while supporting interactive no-auth-key mode too', () => {
        const yamlStr = renderClashFromIniTemplate(sampleIniTemplate, {
            proxies: sampleProxies,
            ruleLevel: '',
            isMeta: false,
            isStash: true,
            managedConfigUrl: `https://misub.example.com/${TEST_ACCESS_TOKEN}/mob?ts_host=iphone`,
            tailscale: {
                enabled: true,
                mode: 'mobile',
                authKey: '',
                hostname: 'iphone',
            },
        });

        expect(yamlStr.startsWith('#SUBSCRIBED ')).toBe(true);
        const parsed = yaml.load(yamlStr);

        const tailnet = parsed.proxies.find((p) => p.name === TAILSCALE_PROXY_NAME);
        expect(tailnet).toEqual({
            name: 'Tailnet',
            type: 'tailscale',
            hostname: 'iphone',
            udp: true,
        });
        expect(tailnet).not.toHaveProperty('auth-key');
        expect(tailnet).not.toHaveProperty('accept-routes');
        expect(tailnet).not.toHaveProperty('ephemeral');
        expect(parsed.sniffer).toBeUndefined();
        expect(parsed.rules.slice(0, 2)).toEqual(MOBILE_TAILSCALE_RULES);
        expect(parsed.rules).not.toContain(DESKTOP_TAILSCALE_DIRECT_RULE);
    });

    it('mode B (desktop): injects tun route exclusions, DNS filters/policy, and top 100.64 DIRECT rule without Tailnet proxy', () => {
        const customDnsOverride = [
            'dns:',
            '  enable: true',
            '  ipv6: false',
            '  fake-ip-filter:',
            '    - geosite:cn',
            '  nameserver:',
            '    - https://1.1.1.1/dns-query#🚀 节点选择',
            '  nameserver-policy:',
            '    "geosite:cn":',
            '      - https://223.5.5.5/dns-query',
            '  proxy-server-nameserver:',
            '    - 223.5.5.5',
        ].join('\n');

        const yamlStr = renderClashFromIniTemplate(sampleIniTemplate, {
            proxies: sampleProxies,
            ruleLevel: 'none',
            isMeta: true,
            isStash: false,
            customDnsOverride,
            tailscale: { enabled: true, mode: 'desktop' },
        });
        const parsed = yaml.load(yamlStr);

        expect(parsed.proxies.find((p) => p.name === TAILSCALE_PROXY_NAME)).toBeUndefined();
        expect(parsed.tun['route-exclude-address']).toEqual([
            '100.64.0.0/10',
            'fd7a:115c:a1e0::/48',
        ]);
        expect(parsed.dns['fake-ip-filter']).toEqual(
            expect.arrayContaining(['geosite:cn', '+.ts.net', 'controlplane.tailscale.com'])
        );
        expect(parsed.dns['nameserver-policy']['+.ts.net']).toBe('100.100.100.100');
        expect(parsed.dns['nameserver-policy']['geosite:cn']).toEqual([
            'https://223.5.5.5/dns-query',
        ]);
        expect(parsed.rules[0]).toBe(DESKTOP_TAILSCALE_DIRECT_RULE);
        expect(parsed.rules.filter((r) => r === DESKTOP_TAILSCALE_DIRECT_RULE)).toHaveLength(1);
    });

    it('works cleanly on built-in Clash generator and deduplicates repeated calls', () => {
        const yamlStr = generateBuiltinClashConfig(sampleNodesText, {
            userAgent: 'FlClash/0.8.0',
            isMeta: true,
            tailscale: {
                enabled: true,
                mode: 'mobile',
                authKey: TEST_AUTH_KEY,
                hostname: 'flclash-android',
            },
        });
        const parsed = yaml.load(yamlStr);
        expect(parsed.proxies.filter((p) => p.name === 'Tailnet')).toHaveLength(1);
        expect(parsed.rules.slice(0, 2)).toEqual(MOBILE_TAILSCALE_RULES);
        expect(parsed.rules).not.toContain(DESKTOP_TAILSCALE_DIRECT_RULE);

        const once = applyTailscaleInjection(parsed, { tailscale: { enabled: true, mode: 'desktop' } });
        const twice = applyTailscaleInjection(once, { tailscale: { enabled: true, mode: 'desktop' } });
        expect(twice.tun['route-exclude-address']).toEqual([
            '100.64.0.0/10',
            'fd7a:115c:a1e0::/48',
        ]);
        expect(twice.rules.filter((r) => r === DESKTOP_TAILSCALE_DIRECT_RULE)).toHaveLength(1);
    });
});

describe('End-to-end handleMisubRequest isolation for shared profiles (2 Profiles total)', () => {
    function createMockEnv({ profiles, subscriptions }) {
        const kvStore = new Map([
            [
                'worker_settings_v1',
                JSON.stringify({
                    profileToken: TEST_PROFILE_TOKEN,
                    mytoken: TEST_MY_TOKEN,
                    FileName: 'MiSub',
                    enableNodeCache: false,
                    enableAccessLog: false,
                    transformConfigMode: 'builtin',
                    transformConfig: 'builtin:clash_misub_minimal',
                }),
            ],
            ['misub_subscriptions_v1', JSON.stringify(subscriptions)],
            ['misub_profiles_v1', JSON.stringify(profiles)],
        ]);
        return {
            TAILSCALE_ACCESS_TOKEN: TEST_ACCESS_TOKEN,
            TAILSCALE_AUTH_KEY: TEST_AUTH_KEY,
            MISUB_KV: {
                get: async (key, type) => {
                    const raw = kvStore.get(key);
                    if (raw === undefined) return null;
                    if (type === 'json') return JSON.parse(raw);
                    return raw;
                },
                getWithMetadata: async (key, type) => {
                    const raw = kvStore.get(key);
                    if (raw === undefined) return { value: null, metadata: null };
                    return {
                        value: type === 'json' ? JSON.parse(raw) : raw,
                        metadata: null,
                    };
                },
                put: async (key, value) => {
                    kvStore.set(key, typeof value === 'string' ? value : JSON.stringify(value));
                },
                delete: async (key) => kvStore.delete(key),
                list: async () => ({ keys: [...kvStore.keys()].map((name) => ({ name })) }),
            },
        };
    }

    it('shares exact same 2 Profiles: friends on /group/... get normal proxy only; owner short entry /{TAILSCALE_ACCESS_TOKEN}/... gets Tailscale', async () => {
        const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
        const logSpy = vi.spyOn(console, 'log').mockImplementation(() => {});
        try {
            const profiles = [
                {
                    id: 'mobile-shared-id',
                    name: '万人骑-移动',
                    enabled: true,
                    isPublic: false,
                    subscriptions: [],
                    manualNodes: ['manual-1'],
                },
                {
                    id: 'desktop-shared-id',
                    name: '万人骑',
                    enabled: true,
                    isPublic: false,
                    subscriptions: [],
                    manualNodes: ['manual-1'],
                },
            ];
            const subscriptions = [
                {
                    id: 'manual-1',
                    name: '🇭🇰 香港 1',
                    url: 'ss://YWVzLTEyOC1nY206ZXhhbXBsZQ==@hk1.example.com:443#%E9%A6%99%E6%B8%AF%201',
                    enabled: true,
                },
            ];
            const env = createMockEnv({ profiles, subscriptions });

            // 1. Friend uses shared link (/group/mobile-shared-id?ts=mobile) without owner entry token -> NO Tailnet / NO auth-key!
            const friendRes = await handleMisubRequest({
                request: new Request(
                    `https://misub.example.com/${TEST_PROFILE_TOKEN}/mobile-shared-id?ts=mobile`,
                    { headers: { 'User-Agent': 'Stash/5.0' } }
                ),
                env,
                waitUntil: () => {},
            });
            expect(friendRes.status).toBe(200);
            const friendYaml = await friendRes.text();
            expect(friendYaml).not.toContain(TEST_AUTH_KEY);
            expect(friendYaml).not.toContain('type: tailscale');

            // 2. Owner uses ultra-short private entry path (/{TAILSCALE_ACCESS_TOKEN}/mobile-shared-id) -> Stash Tailnet injected!
            const ownerMobileRes = await handleMisubRequest({
                request: new Request(
                    `https://misub.example.com/${TEST_ACCESS_TOKEN}/mobile-shared-id`,
                    { headers: { 'User-Agent': 'Stash/5.0' } }
                ),
                env,
                waitUntil: () => {},
            });
            expect(ownerMobileRes.status).toBe(200);
            const ownerMobileYaml = await ownerMobileRes.text();
            expect(ownerMobileYaml.startsWith(`#SUBSCRIBED https://misub.example.com/${TEST_ACCESS_TOKEN}/mobile-shared-id`)).toBe(true);
            const ownerMobileDoc = yaml.load(ownerMobileYaml);
            expect(ownerMobileDoc.proxies.find((p) => p.name === 'Tailnet')).toEqual({
                name: 'Tailnet',
                type: 'tailscale',
                'auth-key': TEST_AUTH_KEY,
                hostname: DEFAULT_MOBILE_HOSTNAME,
                udp: true,
            });
            expect(ownerMobileDoc.rules.slice(0, 2)).toEqual(MOBILE_TAILSCALE_RULES);

            // 3. Owner uses ultra-short private entry path on desktop profile -> TUN coexistence injected, no auth-key!
            const ownerDesktopRes = await handleMisubRequest({
                request: new Request(
                    `https://misub.example.com/${TEST_ACCESS_TOKEN}/desktop-shared-id`,
                    { headers: { 'User-Agent': 'clash.meta/1.19.31' } }
                ),
                env,
                waitUntil: () => {},
            });
            expect(ownerDesktopRes.status).toBe(200);
            const ownerDesktopYaml = await ownerDesktopRes.text();
            expect(ownerDesktopYaml).not.toContain(TEST_AUTH_KEY);
            const ownerDesktopDoc = yaml.load(ownerDesktopYaml);
            expect(ownerDesktopDoc.tun['route-exclude-address']).toEqual([
                '100.64.0.0/10',
                'fd7a:115c:a1e0::/48',
            ]);
            expect(ownerDesktopDoc.dns['nameserver-policy']['+.ts.net']).toBe('100.100.100.100');
            expect(ownerDesktopDoc.rules[0]).toBe(DESKTOP_TAILSCALE_DIRECT_RULE);
        } finally {
            warnSpy.mockRestore();
            logSpy.mockRestore();
        }
    });
});
