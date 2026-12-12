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

// 桌面端 P2P 组网与原生语音客户端保留直连打洞（必须在浏览器 WebRTC 拦截前或与之互不重叠）
export const DESKTOP_P2P_DIRECT_RULES = Object.freeze([
    'PROCESS-NAME,easytier-core,DIRECT',
    'AND,((OR,(PROCESS-NAME,WeChat),(PROCESS-NAME,QQ),(PROCESS-NAME,Microsoft Teams),(PROCESS-NAME,MSTeams)),(OR,(DST-PORT,3478),(DST-PORT,19302))),DIRECT',
]);

// 桌面端浏览器 WebRTC STUN 端口统一阻断，防止通过公网 STUN 暴露本地真实公网 IP
export const DESKTOP_BROWSER_WEBRTC_BLOCK_RULES = Object.freeze([
    'AND,((OR,(PROCESS-NAME,zen),(PROCESS-NAME,plugin-container),(PROCESS-NAME,firefox),(PROCESS-NAME,Google Chrome),(PROCESS-NAME,Google Chrome Helper),(PROCESS-NAME,Arc),(PROCESS-NAME,Safari),(PROCESS-NAME,com.apple.WebKit.Networking),(PROCESS-NAME,Brave Browser),(PROCESS-NAME,Microsoft Edge)),(OR,(DST-PORT,3478),(DST-PORT,19302))),REJECT',
]);

// 全平台（含 iOS Stash / 移动端）通用的主流浏览器 WebRTC STUN/TURN 检测服务器阻断
export const WEBRTC_STUN_BLOCK_RULES = Object.freeze([
    'DOMAIN,stun.cloudflare.com,REJECT',
    'DOMAIN,turn.cloudflare.com,REJECT',
    'DOMAIN,stun.l.google.com,REJECT',
    'DOMAIN,stun1.l.google.com,REJECT',
    'DOMAIN,stun2.l.google.com,REJECT',
    'DOMAIN,stun3.l.google.com,REJECT',
    'DOMAIN,stun4.l.google.com,REJECT',
    'DOMAIN-SUFFIX,stun.twilio.com,REJECT',
]);

// Stash（iOS/macOS）不支持 Mihomo AND/PROCESS-NAME 复合语法，直接拦截通用 STUN 端口以防漏 IP
export const STASH_WEBRTC_PORT_BLOCK_RULES = Object.freeze([
    'DST-PORT,3478,REJECT',
    'DST-PORT,19302,REJECT',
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
        const isStash = Boolean(options.isStash);
        const skipCidrDirect =
            options.tailscale?.enabled && options.tailscale?.mode === TAILSCALE_MODES.MOBILE;
        const candidatePrivateRules = skipCidrDirect
            ? PRIVATE_NETWORK_RULES.filter((rule) => rule !== DESKTOP_TAILSCALE_DIRECT_RULE)
            : PRIVATE_NETWORK_RULES;
        const candidateWebrtcRules = isStash
            ? [...WEBRTC_STUN_BLOCK_RULES, ...STASH_WEBRTC_PORT_BLOCK_RULES]
            : [
                  ...DESKTOP_P2P_DIRECT_RULES,
                  ...DESKTOP_BROWSER_WEBRTC_BLOCK_RULES,
                  ...WEBRTC_STUN_BLOCK_RULES,
              ];
        const rules = Array.isArray(config.rules) ? config.rules.map(String) : [];
        const orderedHead = [...candidatePrivateRules, ...candidateWebrtcRules];
        const headSet = new Set(orderedHead);
        const tail = rules.filter((rule) => !headSet.has(rule));
        const nextRules = [...orderedHead, ...tail];
        if (
            nextRules.length !== rules.length ||
            nextRules.some((rule, idx) => rule !== rules[idx])
        ) {
            hardened.rules = nextRules;
        }
    }

    return applyTailscaleInjection(hardened, {
        tailscale: options.tailscale,
        isStash: Boolean(options.isStash),
    });
}
