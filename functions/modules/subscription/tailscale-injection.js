export const TAILSCALE_MODES = Object.freeze({
    MOBILE: 'mobile',
    DESKTOP: 'desktop',
});

export const TAILSCALE_PROXY_NAME = 'Tailnet';
export const DEFAULT_MOBILE_HOSTNAME = 'mobile-proxy';

export const DESKTOP_TUN_EXCLUDE_ADDRESSES = Object.freeze([
    '100.64.0.0/10',
    'fd7a:115c:a1e0::/48',
]);

export const DESKTOP_FAKE_IP_FILTERS = Object.freeze([
    '+.ts.net',
    '+.tailscale.com',
    '+.tailscale.io',
    'controlplane.tailscale.com',
]);

export const DESKTOP_NAMESERVER_POLICY = Object.freeze({
    '+.ts.net': '100.100.100.100',
});

export const MOBILE_TAILSCALE_RULES = Object.freeze([
    `IP-CIDR,100.64.0.0/10,${TAILSCALE_PROXY_NAME},no-resolve`,
    `DOMAIN-SUFFIX,ts.net,${TAILSCALE_PROXY_NAME}`,
]);

export const DESKTOP_TAILSCALE_DIRECT_RULE = 'IP-CIDR,100.64.0.0/10,DIRECT,no-resolve';

const HOSTNAME_PATTERN = /^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/;
const MOBILE_UA_OR_PROFILE_PATTERN =
    /stash|flclash|clashmetaforandroid|cmfa|android|iphone|ipad|ios|mobile|移动/i;

function isPlainObject(value) {
    return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

export function timingSafeEqualStrings(a, b) {
    const encoder = new TextEncoder();
    const bytesA = encoder.encode(String(a || ''));
    const bytesB = encoder.encode(String(b || ''));
    const maxLen = Math.max(bytesA.length, bytesB.length);
    let diff = bytesA.length ^ bytesB.length;
    for (let i = 0; i < maxLen; i++) {
        diff |= (bytesA[i] ?? 0) ^ (bytesB[i] ?? 0);
    }
    return diff === 0 && bytesA.length > 0;
}

export function isTailscaleEntryToken(token, env) {
    const accessToken = String(env?.TAILSCALE_ACCESS_TOKEN || '').trim();
    if (!accessToken || !token) return false;
    return timingSafeEqualStrings(token, accessToken);
}

export function sanitizeTailscaleHostname(raw, fallback = DEFAULT_MOBILE_HOSTNAME) {
    const candidate = String(raw || '').trim();
    if (!candidate || !HOSTNAME_PATTERN.test(candidate)) {
        return fallback;
    }
    return candidate;
}

function dedupeAppendStrings(existing, additions) {
    const base = Array.isArray(existing) ? existing.map(String) : [];
    const seen = new Set(base);
    const merged = [...base];
    for (const item of additions) {
        if (!seen.has(item)) {
            seen.add(item);
            merged.push(item);
        }
    }
    return merged;
}

export function stripTailscaleQueryParams(rawUrl, options = {}) {
    try {
        const parsed = new URL(rawUrl);
        parsed.searchParams.delete('ts');
        parsed.searchParams.delete('ts_key');
        parsed.searchParams.delete('ts_host');
        parsed.searchParams.delete('ts_auth');
        if (options.replaceToken && options.profileToken) {
            const segments = parsed.pathname.split('/');
            const idx = segments.findIndex((seg) => seg === options.replaceToken);
            if (idx >= 0) {
                segments[idx] = options.profileToken;
                parsed.pathname = segments.join('/');
            }
        }
        return parsed.toString();
    } catch {
        return rawUrl;
    }
}

function inferTailscaleMode({ searchParams, userAgent = '', currentProfile = null }) {
    const explicit = String(searchParams?.get('ts') || '')
        .trim()
        .toLowerCase();
    if (explicit === 'off' || explicit === 'false' || explicit === '0') {
        return null;
    }
    if (explicit === TAILSCALE_MODES.MOBILE || explicit === TAILSCALE_MODES.DESKTOP) {
        return explicit;
    }
    const hint = `${userAgent || ''} ${currentProfile?.name || ''}`;
    return MOBILE_UA_OR_PROFILE_PATTERN.test(hint)
        ? TAILSCALE_MODES.MOBILE
        : TAILSCALE_MODES.DESKTOP;
}

/**
 * 解析并鉴权 Tailscale 注入参数：
 * - 仅允许在 Clash/Mihomo/Stash 输出且命中已授权的非公开私有 Profile 时生效；
 * - 支持两种等价的本人鉴权入口（不增加额外 Profile）：
 *   1. 短路径私人入口：`/{TAILSCALE_ACCESS_TOKEN}/{profileId}`（自动按 Profile/UA 判定移动或桌面模式，无需 URL 参数）；
 *   2. 标准路径叠加参数：`/{profileToken}/{profileId}?ts=mobile&ts_key=...`；
 * - 共享给其他人的 `/{profileToken}/{profileId}` 即使拼接 `?ts=mobile`，若未匹配 `TAILSCALE_ACCESS_TOKEN` 也绝不注入 Tailnet / auth-key；
 * - 移动端密钥支持自动模式（`env.TAILSCALE_AUTH_KEY`）与无私钥交互模式（`TAILSCALE_AUTH_MODE=interactive` 或 `?ts_auth=interactive`）。
 */
export function resolveTailscaleOptions({
    searchParams,
    userAgent = '',
    targetFormat = '',
    currentProfile = null,
    token = '',
    config = {},
    env = {},
} = {}) {
    if (String(targetFormat || '').toLowerCase() !== 'clash') {
        return { enabled: false, mode: null };
    }

    const usedEntryToken = isTailscaleEntryToken(token, env);
    const hasTsParam = Boolean(String(searchParams?.get('ts') || '').trim());

    if (!usedEntryToken && !hasTsParam) {
        return { enabled: false, mode: null };
    }

    const requestedMode = inferTailscaleMode({ searchParams, userAgent, currentProfile });
    if (!requestedMode) {
        return { enabled: false, mode: null };
    }

    const expectedProfileToken = String(config?.profileToken || '').trim();
    const isAuthorizedToken =
        usedEntryToken ||
        (Boolean(expectedProfileToken) && timingSafeEqualStrings(token, expectedProfileToken));
    const isPrivateProfile =
        Boolean(currentProfile) &&
        currentProfile.enabled !== false &&
        currentProfile.isPublic !== true &&
        isAuthorizedToken;

    if (!isPrivateProfile) {
        console.warn(
            `[Tailscale] Ignored ts=${requestedMode} for non-private or unauthorized subscription request.`
        );
        return { enabled: false, mode: null };
    }

    if (requestedMode === TAILSCALE_MODES.DESKTOP) {
        return {
            enabled: true,
            mode: TAILSCALE_MODES.DESKTOP,
        };
    }

    const accessToken = String(env?.TAILSCALE_ACCESS_TOKEN || '').trim();
    if (!accessToken) {
        console.warn(
            '[Tailscale] TAILSCALE_ACCESS_TOKEN is not configured; skipping mobile Tailnet injection.'
        );
        return { enabled: false, mode: null };
    }

    const providedAccessKey = String(searchParams?.get('ts_key') || '').trim();
    const isOwnerAuthorized =
        usedEntryToken || timingSafeEqualStrings(providedAccessKey, accessToken);
    if (!isOwnerAuthorized) {
        console.warn(
            '[Tailscale] Invalid or missing ts_key; serving standard proxy config without Tailnet.'
        );
        return { enabled: false, mode: null };
    }

    const interactiveRequested =
        String(searchParams?.get('ts_auth') || '')
            .trim()
            .toLowerCase() === 'interactive' ||
        String(env?.TAILSCALE_AUTH_MODE || '')
            .trim()
            .toLowerCase() === 'interactive';
    const authKey = String(env?.TAILSCALE_AUTH_KEY || '').trim();

    if (!interactiveRequested && !authKey) {
        console.warn(
            '[Tailscale] TAILSCALE_AUTH_KEY is not configured; skipping mobile Tailnet node injection.'
        );
        return { enabled: false, mode: null };
    }

    return {
        enabled: true,
        mode: TAILSCALE_MODES.MOBILE,
        hostname: sanitizeTailscaleHostname(searchParams?.get('ts_host')),
        authKey: interactiveRequested ? '' : authKey,
    };
}

/**
 * 构建 Tailnet 出站节点对象，按客户端核心自动裁剪兼容字段：
 * - Mihomo (>= v1.19.25): auth-key(可选), hostname, udp, accept-routes, ephemeral
 * - Stash (>= 3.4): 剥离 Stash 未识别的 accept-routes / ephemeral，防止 unknown field 解析报错
 */
export function buildTailscaleProxy({
    authKey = '',
    hostname = DEFAULT_MOBILE_HOSTNAME,
    isStash = false,
} = {}) {
    const proxy = {
        name: TAILSCALE_PROXY_NAME,
        type: 'tailscale',
        ...(authKey ? { 'auth-key': authKey } : {}),
        hostname: sanitizeTailscaleHostname(hostname),
        udp: true,
    };

    if (!isStash) {
        proxy['accept-routes'] = true;
        proxy.ephemeral = false;
    }

    return proxy;
}

function applyMobileTailscaleConfig(config, tailscale, isStash) {
    const next = { ...config };
    const existingProxies = Array.isArray(config.proxies) ? [...config.proxies] : [];
    const hasTailnetProxy = existingProxies.some(
        (proxy) => proxy && String(proxy.name || '').trim() === TAILSCALE_PROXY_NAME
    );

    if (!hasTailnetProxy) {
        existingProxies.push(
            buildTailscaleProxy({
                authKey: tailscale.authKey,
                hostname: tailscale.hostname,
                isStash,
            })
        );
    }
    next.proxies = existingProxies;

    // 严格隔离：确保 Tailnet 不存在于任何普通外网/测速策略组中
    if (Array.isArray(config['proxy-groups'])) {
        next['proxy-groups'] = config['proxy-groups'].map((group) => {
            if (!group || !Array.isArray(group.proxies)) return group;
            return {
                ...group,
                proxies: group.proxies.filter((member) => member !== TAILSCALE_PROXY_NAME),
            };
        });
    }

    const mobileRuleSet = new Set(MOBILE_TAILSCALE_RULES);
    const filteredRules = (Array.isArray(config.rules) ? config.rules.map(String) : []).filter(
        (rule) => rule !== DESKTOP_TAILSCALE_DIRECT_RULE && !mobileRuleSet.has(rule)
    );
    next.rules = [...MOBILE_TAILSCALE_RULES, ...filteredRules];
    return next;
}

function applyDesktopTailscaleConfig(config) {
    const next = { ...config };

    const existingTun = isPlainObject(config.tun) ? { ...config.tun } : {};
    existingTun['route-exclude-address'] = dedupeAppendStrings(
        existingTun['route-exclude-address'],
        DESKTOP_TUN_EXCLUDE_ADDRESSES
    );
    next.tun = existingTun;

    const existingDns = isPlainObject(config.dns) ? { ...config.dns } : {};
    existingDns['fake-ip-filter'] = dedupeAppendStrings(
        existingDns['fake-ip-filter'],
        DESKTOP_FAKE_IP_FILTERS
    );
    const existingPolicy = isPlainObject(existingDns['nameserver-policy'])
        ? { ...existingDns['nameserver-policy'] }
        : {};
    existingDns['nameserver-policy'] = {
        ...existingPolicy,
        ...DESKTOP_NAMESERVER_POLICY,
    };
    next.dns = existingDns;

    const filteredRules = (Array.isArray(config.rules) ? config.rules.map(String) : []).filter(
        (rule) => rule !== DESKTOP_TAILSCALE_DIRECT_RULE
    );
    next.rules = [DESKTOP_TAILSCALE_DIRECT_RULE, ...filteredRules];
    return next;
}

/**
 * 在 Clash 配置导出前执行 Tailscale 模式 A（移动端节点）或模式 B（桌面端 TUN 共存）注入。
 */
export function applyTailscaleInjection(config, options = {}) {
    if (!isPlainObject(config)) return config;
    const tailscale = options?.tailscale;
    if (!tailscale || !tailscale.enabled) return config;

    if (tailscale.mode === TAILSCALE_MODES.MOBILE) {
        return applyMobileTailscaleConfig(config, tailscale, Boolean(options.isStash));
    }

    if (tailscale.mode === TAILSCALE_MODES.DESKTOP) {
        return applyDesktopTailscaleConfig(config);
    }

    return config;
}
