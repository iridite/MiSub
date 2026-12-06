/**
 * Clash / Mihomo 输出加固层。
 *
 * 这里只放"无论用户模板怎么写都必须成立"的不变量，与 safe-dns.js 的分工一致：
 * - 域名还原（sniffer）：客户端用自己的解析器拿到真实 IP 时，内核仍能按域名命中规则；
 *   缺少它时，模板里的 DOMAIN-SUFFIX / RULE-SET(domain) 全部失效，流量一律落到 MATCH。
 * - 私网与回环直连：局域网、组网工具（EZT / Tailscale）的地址永远不进代理。
 *
 * 模板可以追加规则，但不能取消这两条。
 */

import {
    applyTailscaleInjection,
    DESKTOP_TAILSCALE_DIRECT_RULE,
    TAILSCALE_MODES,
} from './tailscale-injection.js';

export function buildMihomoSnifferConfig() {
    return {
        enable: true,
        // 客户端拿到污染/真实 IP（绕过内核 DNS）时，嗅探 SNI 并强制覆盖连接目的地。
        // 不开 override-destination 的话，即使内核识别出域名，发往远端的仍是污染 IP，握手会卡死。
        'parse-pure-ip': true,
        'override-destination': true,
        sniff: {
            // 邮件客户端（Apple Mail / 第三方）直接连 IMAPS/SMTPS 的隐式 TLS 端口，
            // 客户端自己的解析器给出的是真实 IP，不嗅探这些端口就还原不出域名，
            // 规则集只能按 IP 命中，最终一律落到 MATCH 兜底（表现为 SSL/TLS 握手被掐断）。
            TLS: { ports: [443, 8443, 993, 995, 465], 'override-destination': true },
            HTTP: { ports: [80, 8080], 'override-destination': true },
            QUIC: { ports: [443], 'override-destination': true },
        },
    };
}

export const PRIVATE_NETWORK_RULES = Object.freeze([
    'IP-CIDR,10.0.0.0/8,DIRECT,no-resolve',
    'IP-CIDR,172.16.0.0/12,DIRECT,no-resolve',
    'IP-CIDR,192.168.0.0/16,DIRECT,no-resolve',
    'IP-CIDR,100.64.0.0/10,DIRECT,no-resolve',
    'IP-CIDR,169.254.0.0/16,DIRECT,no-resolve',
    'IP-CIDR6,fc00::/7,DIRECT,no-resolve',
    'IP-CIDR6,fe80::/10,DIRECT,no-resolve',
]);

/**
 * 给已经组装好的 Clash 配置对象追加加固项。
 * 规则按原顺序前插，MATCH 仍然留在最后；模板里已有的同款规则不重复添加。
 *
 * @param {Object} config 已组装的 Clash 配置对象
 * @param {{ enableSniffer?: boolean, enablePrivateRules?: boolean }} [options]
 *   enableSniffer 仅 Mihomo/Meta 支持；enablePrivateRules 在 Hiddify 之类只认纯 MATCH 的
 *   客户端上关闭，避免重新引入导入失败。
 */
export function applyClashHardening(config, options = {}) {
    if (!config || typeof config !== 'object' || Array.isArray(config)) return config;

    const hardened = { ...config };
    if (options.enableSniffer && hardened.sniffer === undefined) {
        hardened.sniffer = buildMihomoSnifferConfig();
    }

    if (options.enablePrivateRules !== false) {
        const skipCidrDirect =
            options.tailscale?.enabled && options.tailscale?.mode === TAILSCALE_MODES.MOBILE;
        const candidatePrivateRules = skipCidrDirect
            ? PRIVATE_NETWORK_RULES.filter((rule) => rule !== DESKTOP_TAILSCALE_DIRECT_RULE)
            : PRIVATE_NETWORK_RULES;
        const rules = Array.isArray(config.rules) ? config.rules.map(String) : [];
        const present = new Set(rules);
        const missing = candidatePrivateRules.filter((rule) => !present.has(rule));
        if (missing.length > 0) {
            hardened.rules = [...missing, ...(Array.isArray(config.rules) ? config.rules : [])];
        }
    }

    return applyTailscaleInjection(hardened, {
        tailscale: options.tailscale,
        isStash: Boolean(options.isStash),
    });
}
