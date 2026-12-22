import yaml from 'js-yaml';

export const DNS_MODES = Object.freeze({
    CLEAN: 'clean',
    POLLUTED: 'polluted',
});

export const DNS_PROXY_GROUP = '🌐 DNS 出口';
export const SINGBOX_CN_RULE_SET = 'geosite-cn';
// 客户端把系统 DNS 指向这个地址，查询才会进内核，从而拿到 fake-ip 并命中域名规则。
// 只绑回环：allow-lan 为 false，不需要也不应该对局域网暴露。
export const DEFAULT_DNS_LISTEN = '127.0.0.1:53';
// 启用 IPv6 时的 fake-ip v6 段：必须用公网段，默认的 ULA（fc00::/7）会被 Chromium 的
// Local Network Access 判定为内网，导致第三方脚本（Cloudflare Turnstile 等）静默失败。
export const IPV6_FAKE_RANGE6 = '2001:2::/48';

export const DEFAULT_DNS_POLICY = Object.freeze({
    // 明文 UDP 只用于 bootstrap（default-nameserver）和局域网私有域。
    domestic: ['223.5.5.5', '119.29.29.29'],
    // 国内域名与直连出站一律用加密 DoH：明文 UDP:53 在部分网络（酒店/公司/被劫持的宽带）
    // 会被链路丢弃，表现为国内域名解析超时、直连站点打不开；DoH 用 IP 直连，无需额外 bootstrap，
    // 多运营商并发，取最快响应。
    domesticEncrypted: [
        'https://223.5.5.5/dns-query',
        'https://223.6.6.6/dns-query',
        'https://120.53.53.53/dns-query',
    ],
    foreign: ['udp://8.8.8.8:53', 'udp://1.1.1.1:53'],
    polluted: ['https://8.8.8.8/dns-query', 'https://1.1.1.1/dns-query'],
});

const SAFE_DNS_FIELDS = [
    'cache-algorithm',
    'fake-ip-range',
    'fake-ip-filter-mode',
    'fake-ip-ttl',
    'use-hosts',
    'use-system-hosts',
];

const DNS_HOST_PATTERN =
    /^(?:(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}|(?:\d{1,3}\.){3}\d{1,3}|\[[0-9a-f:]+\])$/i;
const DNS_SCHEME_PATTERN = /^(?:udp|tcp|tls|https):\/\//i;

function isObject(value) {
    return value && typeof value === 'object' && !Array.isArray(value);
}

function clone(value) {
    if (Array.isArray(value)) return value.map(clone);
    if (isObject(value))
        return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, clone(item)]));
    return value;
}

function parseOverride(raw) {
    if (isObject(raw)) return raw;
    if (typeof raw !== 'string' || !raw.trim()) return {};

    try {
        const parsed = yaml.load(raw.trim());
        if (!isObject(parsed)) return {};
        return isObject(parsed.dns) ? parsed.dns : parsed;
    } catch {
        return {};
    }
}

function normalizeMode(value) {
    return String(value || '')
        .trim()
        .toLowerCase() === DNS_MODES.POLLUTED
        ? DNS_MODES.POLLUTED
        : DNS_MODES.CLEAN;
}

function resolverHost(value) {
    const raw = String(value || '').trim();
    if (!raw || raw.includes('#') || raw === 'system') return raw === 'system' ? raw : '';

    const candidate = DNS_SCHEME_PATTERN.test(raw) ? raw : `udp://${raw}`;
    try {
        const parsed = new URL(candidate);
        const host = parsed.hostname.replace(/^\[|\]$/g, '');
        if (!DNS_HOST_PATTERN.test(parsed.hostname)) return '';
        if (host === 'localhost' || host === '::1' || /^127\./.test(host) || /^0\./.test(host))
            return '';
        return raw;
    } catch {
        return '';
    }
}

function resolverList(value, fallback) {
    const values = Array.isArray(value) ? value : typeof value === 'string' ? [value] : [];
    const normalized = values.map(resolverHost).filter(Boolean);
    return normalized.length > 0 ? normalized : [...fallback];
}

function plainResolver(value) {
    const raw = String(value || '').trim();
    if (!raw || raw === 'system') return '';

    const candidate = DNS_SCHEME_PATTERN.test(raw) ? raw : `udp://${raw}`;
    try {
        const parsed = new URL(candidate);
        const host = parsed.hostname.replace(/^\[|\]$/g, '');
        if (!DNS_HOST_PATTERN.test(parsed.hostname)) return '';
        const formattedHost = host.includes(':') ? `[${host}]` : host;
        return `udp://${formattedHost}:53`;
    } catch {
        return '';
    }
}

function policyInput(override) {
    return isObject(override.policy) ? { ...override, ...override.policy } : override;
}

export function resolveDnsPolicy(raw, options = {}) {
    const override = parseOverride(raw);
    const input = policyInput(override);
    const mode = normalizeMode(options.mode || input.mode || input['dns-mode']);

    const foreign = resolverList(
        input.foreign ||
            input.foreignNameservers ||
            input['foreign-nameserver'] ||
            input.nameserver,
        DEFAULT_DNS_POLICY.foreign
    );
    const plainForeign =
        mode === DNS_MODES.CLEAN ? foreign.map(plainResolver).filter(Boolean) : foreign;

    return {
        mode,
        domestic: resolverList(
            input.domestic ||
                input.domesticNameservers ||
                input['domestic-nameserver'] ||
                input['default-nameserver'],
            DEFAULT_DNS_POLICY.domestic
        ),
        domesticEncrypted: resolverList(
            input.domesticEncrypted ||
                input.domesticEncryptedNameservers ||
                input['domestic-encrypted-nameserver'],
            DEFAULT_DNS_POLICY.domesticEncrypted
        ),
        foreign: plainForeign.length > 0 ? plainForeign : [...DEFAULT_DNS_POLICY.foreign],
        polluted: resolverList(
            input.polluted ||
                input.pollutedNameservers ||
                input['polluted-nameserver'] ||
                input.fallback,
            DEFAULT_DNS_POLICY.polluted
        ),
    };
}

function withProxy(value, proxyGroup) {
    const raw = String(value || '').trim();
    if (!raw || raw === 'system') return raw;
    return `${raw}#${proxyGroup}`;
}

function cloneResolverPolicy(policy) {
    return {
        mode: policy.mode,
        domestic: [...policy.domestic],
        domesticEncrypted: [...policy.domesticEncrypted],
        foreign: [...policy.foreign],
        polluted: [...policy.polluted],
    };
}

export const DEFAULT_DNS_CONFIG = {
    enable: true,
    listen: DEFAULT_DNS_LISTEN,
    ipv6: false,
    'enhanced-mode': 'fake-ip',
    'fake-ip-range': '198.18.0.1/16',
    'fake-ip-filter-mode': 'blacklist',
    'fake-ip-filter': [
        'geosite:private',
        'geosite:category-ntp',
        '*.lan',
        '*.local',
        'localhost',
        '*.arpa',
        // STUN 必须拿真实 IP：走 fake-ip 会让 WebRTC/语音视频的 NAT 打洞拿不到映射（微信、Teams 通话卡住）。
        'stun.*.*',
        'stun.*.*.*',
        '+.stun.*',
        // 系统网络探测与时间同步：fake-ip 会让「已连接但无互联网」的判定失效、NTP 走代理。
        '*.msftconnecttest.com',
        '*.msftncsi.com',
        'xbox.*.microsoft.com',
        '+.xboxlive.com',
        'time.*.com',
        'time.*.gov',
        'time.windows.com',
        'ntp.*.com',
        '+.push.apple.com',
        // Tailscale 控制面与 DERP/MagicDNS 必须拿真实 IP，否则原生 tailscaled 会因 fake-ip 超时
        '+.tailscale.com',
        '+.tailscale.io',
        '+.ts.net',
    ],
    'use-hosts': true,
    'use-system-hosts': true,
    'respect-rules': true,
    'default-nameserver': [...DEFAULT_DNS_POLICY.domestic],
    nameserver: DEFAULT_DNS_POLICY.foreign.map((value) => withProxy(value, DNS_PROXY_GROUP)),
    'nameserver-policy': {
        'geosite:private': [...DEFAULT_DNS_POLICY.domestic],
        'geosite:cn': [...DEFAULT_DNS_POLICY.domesticEncrypted],
        'geosite:bytedance': [...DEFAULT_DNS_POLICY.domesticEncrypted],
        'geosite:geolocation-!cn': DEFAULT_DNS_POLICY.foreign.map((value) =>
            withProxy(value, DNS_PROXY_GROUP)
        ),
    },
    'proxy-server-nameserver': [
        ...DEFAULT_DNS_POLICY.domestic,
        ...DEFAULT_DNS_POLICY.domesticEncrypted,
    ],
    'direct-nameserver': [...DEFAULT_DNS_POLICY.domesticEncrypted],
    'direct-nameserver-follow-policy': true,
    fallback: [],
    'fallback-filter': {
        geoip: true,
        'geoip-code': 'CN',
        ipcidr: ['240.0.0.0/4', '0.0.0.0/32', '127.0.0.0/8', '100.64.0.0/10'],
    },
};

export function isExplicitDnsBlock(override) {
    if (!isObject(override)) return false;
    return (
        override.enable !== undefined ||
        override['enhanced-mode'] !== undefined ||
        override['proxy-server-nameserver'] !== undefined ||
        (Array.isArray(override.nameserver) && isObject(override['nameserver-policy']))
    );
}

const STASH_UNSUPPORTED_DNS_KEYS = [
    'listen',
    'respect-rules',
    'direct-nameserver',
    'direct-nameserver-follow-policy',
    'cache-algorithm',
    'fake-ip-filter-mode',
    'fake-ip-range6',
];

function hasProxyGroupTag(entry) {
    const raw = String(entry || '').trim();
    return raw.includes('#') && !/#h3=true$/i.test(raw);
}

/**
 * 清理 Stash 5.0 不支持的 Mihomo 专有 DNS 字段，并剔除 DoH URL 末尾的 #策略组 后缀
 * （Stash DoH 仅认 #h3=true，带 #策略组 会导致解析报错或直连境外 DoH 超时）。
 */
export function sanitizeDnsForStash(dnsConfig) {
    if (!isObject(dnsConfig)) return dnsConfig;
    const sanitized = clone(dnsConfig);

    for (const key of STASH_UNSUPPORTED_DNS_KEYS) {
        delete sanitized[key];
    }

    if (Array.isArray(sanitized.nameserver) && sanitized.nameserver.some(hasProxyGroupTag)) {
        sanitized.nameserver = [...DEFAULT_DNS_POLICY.domesticEncrypted];
    }

    if (isObject(sanitized['nameserver-policy'])) {
        for (const [domainKey, policyVal] of Object.entries(sanitized['nameserver-policy'])) {
            const entries = Array.isArray(policyVal) ? policyVal : [policyVal];
            if (entries.some(hasProxyGroupTag)) {
                delete sanitized['nameserver-policy'][domainKey];
            }
        }

        // iOS 通过 DNS-SD 发现内网服务，不要把 10/8 反查交给公共解析器。
        const policy = sanitized['nameserver-policy'];
        if (policy['geosite:private']) {
            policy['+.10.in-addr.arpa'] ??= 'system';
        }
    }

    if (Array.isArray(sanitized.fallback)) {
        const filteredFallback = sanitized.fallback.filter((entry) => !hasProxyGroupTag(entry));
        if (filteredFallback.length > 0) {
            sanitized.fallback = filteredFallback;
        } else {
            delete sanitized.fallback;
            delete sanitized['fallback-filter'];
        }
    }

    return sanitized;
}

export function resolveSafeDnsConfig(raw, options = {}) {
    const rawOverride = parseOverride(raw);
    const finalizeDns = (dnsObj) =>
        options.isStash === true ? sanitizeDnsForStash(dnsObj) : dnsObj;

    if (isExplicitDnsBlock(rawOverride)) {
        const explicit = clone(rawOverride);
        // 用户显式 DNS 块原样保留，只补上缺失的监听地址；写 listen: '' 可以主动关掉。
        if (explicit.listen === undefined) explicit.listen = DEFAULT_DNS_LISTEN;
        // 显式块同样要满足 fake-ip v6 段的不变量：默认的 fc00::/7 会被 Chromium 的
        // Local Network Access 判为内网，导致第三方脚本静默失败。
        if (explicit.ipv6 === true && explicit['fake-ip-range6'] === undefined) {
            explicit['fake-ip-range6'] = IPV6_FAKE_RANGE6;
        }
        return finalizeDns(explicit);
    }

    const policy = resolveDnsPolicy(raw, options);
    const proxyGroup = String(options.proxyGroup || DNS_PROXY_GROUP);
    const foreign = policy.mode === DNS_MODES.POLLUTED ? policy.polluted : policy.foreign;
    const dns = clone(DEFAULT_DNS_CONFIG);

    dns['default-nameserver'] = [...policy.domestic];
    dns.nameserver = foreign.map((value) => withProxy(value, proxyGroup));
    dns['nameserver-policy'] = {
        'geosite:private': [...policy.domestic],
        'geosite:cn': [...policy.domesticEncrypted],
        'geosite:bytedance': [...policy.domesticEncrypted],
        ...options.subscriptionDnsPolicies?.reduce((acc, item) => {
            if (item && item.policy && isObject(item.policy)) {
                Object.assign(acc, item.policy);
            } else if (item && item.domains && item.nameservers) {
                acc[item.domains] = item.nameservers;
            }
            return acc;
        }, {}),
        'geosite:geolocation-!cn': foreign.map((value) => withProxy(value, proxyGroup)),
    };
    dns['proxy-server-nameserver'] = [...policy.domestic, ...policy.domesticEncrypted];
    dns['direct-nameserver'] = [...policy.domesticEncrypted];
    dns.fallback =
        policy.mode === DNS_MODES.POLLUTED
            ? foreign.map((value) => withProxy(value, proxyGroup))
            : [];

    const override = policyInput(rawOverride);
    SAFE_DNS_FIELDS.forEach((key) => {
        if (override[key] === undefined) return;
        if (
            key === 'fake-ip-filter-mode' &&
            !['blacklist', 'whitelist', 'rule'].includes(String(override[key]))
        )
            return;
        if (['use-hosts', 'use-system-hosts'].includes(key)) {
            dns[key] = Boolean(override[key]);
            return;
        }
        if (key === 'fake-ip-filter') {
            if (
                Array.isArray(override[key]) &&
                override[key].every((item) => typeof item === 'string')
            ) {
                dns[key] = [...override[key]];
            }
            return;
        }
        if (typeof override[key] === 'string' || typeof override[key] === 'number')
            dns[key] = override[key];
    });

    dns.enable = true;
    // 默认纯 IPv4：机场节点绝大多数没有 IPv6 出口（实测 4 个节点里 3 个连不上 v6 目标），
    // 开启后 AAAA 会返回真实 v6 地址，应用却连不上。要开就显式在 customDnsOverride 里写 ipv6: true。
    const ipv6Enabled = resolveIpv6Flag(raw);
    dns.ipv6 = ipv6Enabled;
    if (ipv6Enabled) {
        dns['fake-ip-range6'] = IPV6_FAKE_RANGE6;
    } else {
        delete dns['fake-ip-range6'];
    }
    dns['enhanced-mode'] = 'fake-ip';
    dns['respect-rules'] = true;
    return finalizeDns(dns);
}

/**
 * 读取 IPv6 开关。默认关闭；显式写 `ipv6: true`（可放在 dns 块内或顶层）才启用。
 */
export function resolveIpv6Flag(raw) {
    const parsed = parseOverride(raw);
    const direct = parsed?.ipv6;
    const nested = isObject(parsed?.dns) ? parsed.dns.ipv6 : undefined;
    const value = direct ?? nested;
    return value === true || String(value).toLowerCase() === 'true';
}

function parseSingboxResolver(value, tag, detour) {
    const raw = String(value || '').trim();
    const candidate = DNS_SCHEME_PATTERN.test(raw) ? raw : `udp://${raw}`;
    const parsed = new URL(candidate);
    const type = parsed.protocol.slice(0, -1);
    const server = parsed.hostname.replace(/^\[|\]$/g, '');
    const serverPort = Number(parsed.port) || (type === 'https' ? 443 : type === 'tls' ? 853 : 53);
    const result = { tag, type, server, server_port: serverPort, detour };
    if (type === 'https') result.path = parsed.pathname || '/dns-query';
    if (type === 'tls') result.tls = { enabled: true, server_name: server };
    return result;
}

export function buildSingboxDnsConfig(raw, options = {}) {
    const policy = resolveDnsPolicy(raw, options);
    const proxyGroup = String(options.proxyGroup || DNS_PROXY_GROUP);
    const foreign = policy.mode === DNS_MODES.POLLUTED ? policy.polluted : policy.foreign;
    const domesticServers = policy.domesticEncrypted.map((value, index) =>
        parseSingboxResolver(value, `dns-cn-${index + 1}`, 'DIRECT')
    );
    const foreignServers = foreign.map((value, index) =>
        parseSingboxResolver(value, `dns-foreign-${index + 1}`, proxyGroup)
    );
    const domesticTag = domesticServers[0]?.tag || 'dns-cn-1';
    const foreignTag = foreignServers[0]?.tag || 'dns-foreign-1';

    return {
        strategy: 'prefer_ipv4',
        servers: [...domesticServers, ...foreignServers],
        rules: [
            { rule_set: [SINGBOX_CN_RULE_SET], action: 'route', server: domesticTag },
            { domain_suffix: ['.cn', '.lan', '.local'], action: 'route', server: domesticTag },
        ],
        final: foreignTag,
    };
}

export function cloneDnsPolicy(raw, options = {}) {
    return cloneResolverPolicy(resolveDnsPolicy(raw, options));
}
