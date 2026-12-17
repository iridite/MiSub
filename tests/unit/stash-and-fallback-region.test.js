import { describe, expect, it } from 'vitest';
import yaml from 'js-yaml';
import { renderClashFromIniTemplate } from '../../functions/modules/subscription/template-pipeline.js';
import { ProcessorService } from '../../functions/services/processor-service.js';

const SAMPLE_NODE_LIST = [
    'ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@1.1.1.1:443#🇯🇵Japan 01',
    'ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@2.2.2.2:443#🇭🇰Hong Kong 03',
    'ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@3.3.3.3:443#🇺🇸United States 01',
].join('\n');

const SAMPLE_INI_TEMPLATE = `[custom]
ruleset=DIRECT,https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/private.mrs
ruleset=🐟 兜底,[]FINAL

custom_proxy_group=🚀 节点选择\`select\`[]♻️ 自动选择\`[]<%regionStrategyChain%>\`[]DIRECT
custom_proxy_group=♻️ 自动选择\`url-test\`.*\`https://cp.cloudflare.com/generate_204\`300,,50
custom_proxy_group=🔯 故障转移\`fallback\`[]♻️ 自动选择\`[]🇯🇵 日本节点\`https://cp.cloudflare.com/generate_204\`60,,50
custom_proxy_group=🇭🇰 香港节点\`fallback\`^(?!.*(下载专用)).*(Hong ?Kong)\`https://cp.cloudflare.com/generate_204\`300
custom_proxy_group=🇯🇵 日本节点\`fallback\`^(?!.*(下载专用)).*(Japan)\`https://cp.cloudflare.com/generate_204\`300
custom_proxy_group=🇺🇸 美国节点\`fallback\`^(?!.*(下载专用)).*(United ?States)\`https://cp.cloudflare.com/generate_204\`300
custom_proxy_group=🐟 兜底\`select\`[]🔯 故障转移\`[]🚀 节点选择\`[]DIRECT
`;

const SAMPLE_EXPLICIT_DNS_OVERRIDE = `dns:
  enable: true
  ipv6: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  fake-ip-range6: 2001:2::/48
  fake-ip-filter-mode: blacklist
  fake-ip-filter:
    - geosite:private
    - jv.nekorect.eu.org
  use-hosts: true
  use-system-hosts: true
  respect-rules: true
  default-nameserver:
    - 223.5.5.5
  nameserver:
    - https://1.1.1.1/dns-query#🚀 节点选择
    - https://8.8.8.8/dns-query#🚀 节点选择
  nameserver-policy:
    "jv.nekorect.eu.org":
      - https://223.5.5.5/dns-query
    "geosite:private":
      - 223.5.5.5
    "geosite:cn":
      - https://223.5.5.5/dns-query
    "geosite:geolocation-!cn":
      - https://1.1.1.1/dns-query#🚀 节点选择
  proxy-server-nameserver:
    - 223.5.5.5
    - https://223.5.5.5/dns-query
  direct-nameserver:
    - https://223.5.5.5/dns-query
  direct-nameserver-follow-policy: false
  cache-algorithm: arc
`;

describe('fallback regional expansion and Stash output sanitization', () => {
    it('expands fallback regional groups into <%regionStrategyChain%> while excluding auto/failover', () => {
        const rendered = renderClashFromIniTemplate(SAMPLE_INI_TEMPLATE, {
            nodeList: SAMPLE_NODE_LIST,
            isMeta: true,
            isStash: false,
            customDnsOverride: SAMPLE_EXPLICIT_DNS_OVERRIDE,
        });
        const parsed = yaml.load(rendered);
        const selectGroup = parsed['proxy-groups'].find((g) => g.name === '🚀 节点选择');

        expect(selectGroup.proxies).toEqual([
            '♻️ 自动选择',
            '🇭🇰 香港节点',
            '🇯🇵 日本节点',
            '🇺🇸 美国节点',
            'DIRECT',
        ]);
        expect(selectGroup.proxies).not.toContain('🔯 故障转移');
    });

    it('sanitizes Mihomo-only fields and proxy-group DoH tags for Stash while preserving mrs and fallback region groups', () => {
        const subUrl = 'https://misub.nekorect.eu.org/sub/group/mobile-stash';
        const rendered = renderClashFromIniTemplate(SAMPLE_INI_TEMPLATE, {
            nodeList: SAMPLE_NODE_LIST,
            isMeta: true,
            isStash: true,
            managedConfigUrl: subUrl,
            customDnsOverride: SAMPLE_EXPLICIT_DNS_OVERRIDE,
        });

        expect(rendered.startsWith(`#SUBSCRIBED ${subUrl}\n`)).toBe(true);

        const parsed = yaml.load(rendered);
        expect(parsed.sniffer).toBeUndefined();
        expect(parsed['tcp-concurrent']).toBeUndefined();
        expect(parsed['unified-delay']).toBeUndefined();

        const selectGroup = parsed['proxy-groups'].find((g) => g.name === '🚀 节点选择');
        expect(selectGroup.proxies).toContain('🇯🇵 日本节点');
        expect(parsed['rule-providers'].private.format).toBe('mrs');

        const dns = parsed.dns;
        expect(dns.listen).toBeUndefined();
        expect(dns['respect-rules']).toBeUndefined();
        expect(dns['direct-nameserver']).toBeUndefined();
        expect(dns['direct-nameserver-follow-policy']).toBeUndefined();
        expect(dns['cache-algorithm']).toBeUndefined();
        expect(dns['fake-ip-filter-mode']).toBeUndefined();
        expect(dns['fake-ip-range6']).toBeUndefined();

        expect(dns.nameserver.every((item) => !item.includes('#'))).toBe(true);
        expect(dns.nameserver).toContain('https://223.5.5.5/dns-query');
        expect(dns['nameserver-policy']['jv.nekorect.eu.org']).toEqual([
            'https://223.5.5.5/dns-query',
        ]);
        expect(dns['nameserver-policy']['geosite:cn']).toEqual([
            'https://223.5.5.5/dns-query',
        ]);
        expect(dns['nameserver-policy']['geosite:private']).toEqual(['223.5.5.5']);
        expect(dns['nameserver-policy']['+.10.in-addr.arpa']).toBe('system');
        expect(dns['nameserver-policy']['geosite:geolocation-!cn']).toBeUndefined();
        expect(dns['proxy-server-nameserver']).toEqual([
            '223.5.5.5',
            'https://223.5.5.5/dns-query',
        ]);
    });

    it('preserves a dedicated private reverse resolver on Stash', () => {
        const rendered = renderClashFromIniTemplate(SAMPLE_INI_TEMPLATE, {
            nodeList: SAMPLE_NODE_LIST,
            isStash: true,
            customDnsOverride: SAMPLE_EXPLICIT_DNS_OVERRIDE.replace(
                'nameserver-policy:',
                'nameserver-policy:\n    "+.10.in-addr.arpa": 10.0.0.53'
            ),
        });
        expect(yaml.load(rendered).dns['nameserver-policy']['+.10.in-addr.arpa']).toBe('10.0.0.53');
    });

    it('keeps Mihomo sniffer, tcp-concurrent, unified-delay and full DNS policy when isStash is false', () => {
        const rendered = renderClashFromIniTemplate(SAMPLE_INI_TEMPLATE, {
            nodeList: SAMPLE_NODE_LIST,
            isMeta: true,
            isStash: false,
            customDnsOverride: SAMPLE_EXPLICIT_DNS_OVERRIDE,
        });

        expect(rendered.startsWith('#SUBSCRIBED ')).toBe(false);
        const parsed = yaml.load(rendered);
        expect(parsed.sniffer?.enable).toBe(true);
        expect(parsed['tcp-concurrent']).toBe(true);
        expect(parsed['unified-delay']).toBe(true);
        expect(parsed.dns.listen).toBe('127.0.0.1:53');
        expect(parsed.dns['respect-rules']).toBe(true);
        expect(parsed.dns['direct-nameserver']).toEqual(['https://223.5.5.5/dns-query']);
        expect(parsed.dns['cache-algorithm']).toBe('arc');
        expect(parsed.dns['nameserver-policy']['+.10.in-addr.arpa']).toBeUndefined();
        expect(parsed.dns.nameserver).toContain('https://1.1.1.1/dns-query#🚀 节点选择');
        expect(parsed.dns['nameserver-policy']['geosite:geolocation-!cn']).toEqual([
            'https://1.1.1.1/dns-query#🚀 节点选择',
        ]);
    });

    it('forwards isStash through ProcessorService.renderOutput for custom INI templates', async () => {
        const subUrl = 'https://misub.nekorect.eu.org/sub/group/4ad0d15c-3d46-4041-af74-2d9ff1109151';
        const mockStorageAdapter = {
            get: async (key) => {
                if (key === 'misub_rule_templates_v1') {
                    return [
                        {
                            id: 'mrs-cn-lite',
                            name: 'Mobile Lite',
                            type: 'ini',
                            enabled: true,
                            content: SAMPLE_INI_TEMPLATE,
                        },
                    ];
                }
                return null;
            },
        };

        const rendered = await ProcessorService.renderOutput({
            targetFormat: 'clash',
            combinedNodeList: SAMPLE_NODE_LIST,
            subName: '万人骑-移动',
            config: { UpdateInterval: 86400 },
            builtinOptions: {
                isMeta: true,
                isStash: true,
                customDnsOverride: SAMPLE_EXPLICIT_DNS_OVERRIDE,
            },
            templateSource: { kind: 'custom', value: 'mrs-cn-lite' },
            managedConfigUrl: subUrl,
            storageAdapter: mockStorageAdapter,
        });

        expect(rendered.content.startsWith(`#SUBSCRIBED ${subUrl}\n`)).toBe(true);
        const parsed = yaml.load(rendered.content);
        expect(parsed.sniffer).toBeUndefined();
        expect(parsed['tcp-concurrent']).toBeUndefined();
        expect(parsed['unified-delay']).toBeUndefined();
        expect(parsed.dns['respect-rules']).toBeUndefined();
        expect(parsed.dns.listen).toBeUndefined();
        expect(parsed.dns.nameserver.every((item) => !item.includes('#'))).toBe(true);
    });
});
