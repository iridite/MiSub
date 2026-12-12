#!/usr/bin/env node
/**
 * Daily automated watchdog & semantic regression test for MiSub's production rulesets:
 *  1. Rejects archived/dead upstream repos (blackmatrix7, 217heidai, adblockfilters-modified, Lanlan13-14)
 *     and verifies all live GitHub upstream repos are unarchived and recently maintained.
 *  2. Verifies every ruleset URL in config/production-templates/*.ini returns HTTP 200 and non-empty data.
 *  3. Decodes live .mrs rulesets with `mihomo convert-ruleset` and runs top-to-bottom semantic routing
 *     assertions (Doubao/ByteDance, WeChat, WeRead, STUN, Personal, Adblock recall, Google/AI, Telegram).
 */
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import yaml from 'js-yaml';

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const TPL_DIR = path.join(ROOT, 'config/production-templates');
const MIHOMO_BIN = process.env.MIHOMO_BIN || 'mihomo';
const GITHUB_TOKEN = process.env.GITHUB_TOKEN?.trim();

const BANNED_UPSTREAM_PATTERNS = [
    /blackmatrix7\/ios_rule_script/i,
    /217heidai\/adblockfilters/i,
    /Aethersailor\/adblockfilters-modified/i,
    /Lanlan13-14\/Rules/i,
];

function extractGithubRepo(url) {
    try {
        const u = new URL(url);
        if (u.hostname === 'cdn.jsdelivr.net') {
            const m = u.pathname.match(/^\/gh\/([^/@]+)\/([^/@]+)(?:@[^/]+)?\//);
            return m ? `${m[1]}/${m[2]}` : null;
        }
        if (u.hostname === 'raw.githubusercontent.com') {
            const parts = u.pathname.split('/').filter(Boolean);
            return parts.length >= 2 ? `${parts[0]}/${parts[1]}` : null;
        }
    } catch {
        return null;
    }
    return null;
}

function parseRulesetLines(iniText) {
    const rulesets = [];
    for (const rawLine of iniText.split(/\r?\n/)) {
        const line = rawLine.trim();
        if (!/^ruleset=/i.test(line)) continue;
        const body = line.replace(/^ruleset=/i, '');
        const commaIdx = body.indexOf(',');
        if (commaIdx === -1) continue;
        const policy = body.slice(0, commaIdx).trim();
        const source = body.slice(commaIdx + 1).trim();
        if (source === '[]FINAL') {
            rulesets.push({ type: 'FINAL', policy, source });
        } else if (/^https?:\/\//i.test(source)) {
            rulesets.push({ type: 'REMOTE', policy, source });
        }
    }
    return rulesets;
}

class DomainMatcher {
    constructor(lines) {
        this.exact = new Set();
        this.suffix = new Set();
        for (const raw of lines) {
            const s = raw.trim().toLowerCase();
            if (!s) continue;
            if (s.startsWith('+.')) {
                this.suffix.add(s.slice(2));
            } else if (s.startsWith('.')) {
                this.suffix.add(s.slice(1));
            } else {
                this.exact.add(s);
            }
        }
    }

    matches(query) {
        const domain = typeof query === 'string' ? query : query?.domain;
        if (!domain) return false;
        const d = domain.toLowerCase();
        if (this.exact.has(d) || this.suffix.has(d)) return true;
        const parts = d.split('.');
        for (let i = 1; i < parts.length; i += 1) {
            if (this.suffix.has(parts.slice(i).join('.'))) return true;
        }
        return false;
    }
}

class ClassicalMatcher {
    constructor(text) {
        this.domainExact = new Set();
        this.domainSuffix = new Set();
        this.dstPorts = new Set();
        for (const raw of text.split(/\r?\n/)) {
            const line = raw.trim();
            if (!line || line.startsWith('#') || line.startsWith(';')) continue;
            const [typeRaw, valRaw] = line.split(',', 3).map((x) => (x || '').trim());
            const type = typeRaw.toUpperCase();
            if (type === 'DOMAIN' && valRaw) this.domainExact.add(valRaw.toLowerCase());
            if (type === 'DOMAIN-SUFFIX' && valRaw) this.domainSuffix.add(valRaw.toLowerCase());
            if (type === 'DST-PORT' && valRaw) this.dstPorts.add(String(valRaw));
        }
    }

    matches({ domain, port }) {
        if (port !== undefined && this.dstPorts.has(String(port))) return true;
        if (!domain) return false;
        const d = domain.toLowerCase();
        if (this.domainExact.has(d) || this.domainSuffix.has(d)) return true;
        const parts = d.split('.');
        for (let i = 1; i < parts.length; i += 1) {
            if (this.domainSuffix.has(parts.slice(i).join('.'))) return true;
        }
        return false;
    }
}

async function checkDeadRepoGuards(iniFiles) {
    const filesToScan = [
        ...iniFiles.map((f) => path.join(TPL_DIR, f)),
        path.join(ROOT, 'functions/modules/subscription/builtin-template-registry.js'),
        path.join(ROOT, '.github/workflows/deploy.yml'),
    ];
    for (const filePath of filesToScan) {
        const content = await fs.readFile(filePath, 'utf8');
        for (const pattern of BANNED_UPSTREAM_PATTERNS) {
            if (pattern.test(content)) {
                throw new Error(
                    `Banned/archived/high-FP upstream reference ${pattern} found in ${path.relative(ROOT, filePath)}`
                );
            }
        }
    }
    console.log('✓ Anti-dead-repo scan passed across templates, builtin registry, and deploy.yml');
}

async function checkGithubRepoHealth(repos) {
    const ghHeaders = {
        Accept: 'application/vnd.github+json',
        'User-Agent': 'MiSub-Rule-Watchdog',
        ...(GITHUB_TOKEN ? { Authorization: `Bearer ${GITHUB_TOKEN}` } : {}),
    };
    const now = Date.now();
    for (const repo of repos) {
        let data;
        const res = await fetch(`https://api.github.com/repos/${repo}`, {
            headers: ghHeaders,
            signal: AbortSignal.timeout(15_000),
        });
        if (res.ok) {
            data = await res.json();
        } else if (res.status === 403 && !GITHUB_TOKEN) {
            const { stdout } = await execFileAsync('gh', ['api', `repos/${repo}`]);
            data = JSON.parse(stdout);
        } else {
            throw new Error(`GitHub repo check failed for ${repo}: HTTP ${res.status}`);
        }
        if (data.archived) {
            throw new Error(`Upstream repo ${repo} is ARCHIVED! Remove or replace it immediately.`);
        }
        if (repo.toLowerCase() !== 'iridite/misub') {
            const ageDays = (now - Date.parse(data.pushed_at)) / 86_400_000;
            if (ageDays > 30) {
                throw new Error(
                    `Upstream repo ${repo} appears stale (last push ${ageDays.toFixed(1)} days ago)`
                );
            }
            console.log(`✓ Repo ${repo}: active (pushed ${data.pushed_at.slice(0, 10)})`);
        } else {
            console.log(`✓ Repo ${repo}: active`);
        }
    }
}

async function loadRuleMatchers(rulesets, tmpDir) {
    const cache = new Map();
    const compiled = [];

    for (const entry of rulesets) {
        if (entry.type === 'FINAL') {
            compiled.push({ ...entry, matcher: { matches: () => true } });
            continue;
        }
        const url = entry.source;
        if (!cache.has(url)) {
            const isLocalCustomDirect =
                url === 'https://cdn.jsdelivr.net/gh/iridite/MiSub@main/public-src/rules/custom-direct.list';

            if (/\.list$/i.test(url)) {
                const text = isLocalCustomDirect
                    ? await fs.readFile(path.join(ROOT, 'public-src/rules/custom-direct.list'), 'utf8')
                    : await (await fetch(url, { signal: AbortSignal.timeout(20_000) })).text();
                if (!text.trim()) throw new Error(`Empty ruleset text from ${url}`);
                cache.set(url, new ClassicalMatcher(text));
            } else if (/\.mrs$/i.test(url)) {
                const res = await fetch(url, { signal: AbortSignal.timeout(25_000) });
                if (!res.ok) throw new Error(`Failed to fetch ${url}: HTTP ${res.status}`);
                const buf = Buffer.from(await res.arrayBuffer());
                if (buf.length < 32) throw new Error(`Ruleset too small (${buf.length} bytes): ${url}`);

                const isIpCidr = /\/geoip\//i.test(url);
                const mrsPath = path.join(tmpDir, `${cache.size}.mrs`);
                const txtPath = path.join(tmpDir, `${cache.size}.txt`);
                await fs.writeFile(mrsPath, buf);

                if (isIpCidr) {
                    // Verify binary parses cleanly with mihomo convert-ruleset ipcidr
                    await execFileAsync(MIHOMO_BIN, ['convert-ruleset', 'ipcidr', 'mrs', mrsPath, txtPath]);
                    const lines = (await fs.readFile(txtPath, 'utf8')).split(/\r?\n/).filter(Boolean);
                    if (lines.length === 0) throw new Error(`Decoded 0 CIDRs from ${url}`);
                    cache.set(url, { matches: () => false, count: lines.length });
                } else {
                    await execFileAsync(MIHOMO_BIN, ['convert-ruleset', 'domain', 'mrs', mrsPath, txtPath]);
                    const lines = (await fs.readFile(txtPath, 'utf8')).split(/\r?\n/).filter(Boolean);
                    if (lines.length === 0) throw new Error(`Decoded 0 domains from ${url}`);
                    cache.set(url, new DomainMatcher(lines));
                }
            } else {
                throw new Error(`Unsupported ruleset URL format: ${url}`);
            }
        }
        compiled.push({ ...entry, matcher: cache.get(url) });
    }
    return compiled;
}

function evaluateQuery(compiledRules, query) {
    for (const rule of compiledRules) {
        if (rule.matcher.matches(query)) {
            return { policy: rule.policy, matchedSource: rule.source };
        }
    }
    return { policy: 'UNMATCHED', matchedSource: '' };
}

async function checkDnsOverride() {
    const raw = await fs.readFile(path.join(TPL_DIR, 'custom-dns-override.yaml'), 'utf8');
    const parsed = yaml.load(raw);
    const filter = parsed?.dns?.['fake-ip-filter'] || [];
    if (parsed?.dns?.ipv6 !== false) {
        throw new Error('custom-dns-override.yaml must keep dns.ipv6: false');
    }
    for (const req of [
        'geosite:private',
        'geosite:category-ntp',
        'geosite:cn',
        'geosite:bytedance',
        '+.tailscale.com',
        '+.tailscale.io',
        '+.ts.net',
    ]) {
        if (!filter.includes(req)) {
            throw new Error(`custom-dns-override.yaml fake-ip-filter missing ${req}`);
        }
    }
    for (const manualEntry of filter) {
        if (/doubao|tnc0|tnc3|mssdk/i.test(manualEntry)) {
            throw new Error(`Found manual Doubao workaround in fake-ip-filter: ${manualEntry}`);
        }
    }
    console.log(
        '✓ custom-dns-override.yaml verified (ipv6=false, geosite:cn + geosite:bytedance + tailscale filters active)'
    );

    const customDirectRaw = await fs.readFile(path.join(ROOT, 'public-src/rules/custom-direct.list'), 'utf8');
    if (/^\s*DST-PORT,(?:3478|19302)\b/m.test(customDirectRaw)) {
        throw new Error(
            'custom-direct.list must not expose bare DST-PORT,3478/19302 (causes browser WebRTC IP leak)'
        );
    }
    console.log('✓ custom-direct.list verified (no bare 3478/19302 WebRTC leak rule)');
}

async function main() {
    const manifest = JSON.parse(await fs.readFile(path.join(TPL_DIR, 'manifest.json'), 'utf8'));
    const iniFiles = manifest.templates.map((t) => t.file);

    await checkDeadRepoGuards(iniFiles);
    await checkDnsOverride();

    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'misub-watchdog-'));
    try {
        const allRepos = new Set();
        const templateRuleSets = new Map();
        for (const file of iniFiles) {
            const txt = await fs.readFile(path.join(TPL_DIR, file), 'utf8');
            const rs = parseRulesetLines(txt);
            templateRuleSets.set(file, rs);
            for (const entry of rs) {
                const repo = extractGithubRepo(entry.source);
                if (repo) allRepos.add(repo);
            }
        }

        await checkGithubRepoHealth(allRepos);

        const compiledCore = await loadRuleMatchers(templateRuleSets.get('mrs-cn-core.ini'), tmpDir);
        const compiledLite = await loadRuleMatchers(templateRuleSets.get('mrs-cn-lite.ini'), tmpDir);

        const assertions = [
            // Personal & EasyTier STUN (browser WebRTC STUN must NOT fall into custom_direct)
            [{ domain: 'slarker.me', port: 443 }, '🇨🇳 国内直连'],
            [{ domain: 'nekorect.eu.org', port: 443 }, '🇨🇳 国内直连'],
            [{ domain: 'stun.hot-chilli.net', port: 3478 }, '🇨🇳 国内直连'],
            [{ domain: 'stun1.l.google.com', port: 19302 }, '🤖 人工智能'],
            // Doubao / ByteDance voice + TTNet TNC + MSSDK (Zero manual whitelist!)
            [{ domain: 'ime-igw.doubao.com', port: 443 }, '🇨🇳 国内直连'],
            [{ domain: 'frontier100-audio-ime-quic-lf.doubao.com', port: 443 }, '🇨🇳 国内直连'],
            [{ domain: 'lf11-ime-pts-sign.doubaocdn.com', port: 443 }, '🇨🇳 国内直连'],
            [{ domain: 'speech.bytedance.com', port: 443 }, '🇨🇳 国内直连'],
            [{ domain: 'is.snssdk.com', port: 443 }, '🇨🇳 国内直连'],
            [{ domain: 'effect.snssdk.com', port: 443 }, '🇨🇳 国内直连'],
            [{ domain: 'mssdk.bytedance.com', port: 443 }, '🇨🇳 国内直连'],
            [{ domain: 'mssdk.zijieapi.com', port: 443 }, '🇨🇳 国内直连'],
            [{ domain: 'tnc0-aliec2.zijieapi.com', port: 443 }, '🇨🇳 国内直连'],
            [{ domain: 'tnc0-alisc1.zijieapi.com', port: 443 }, '🇨🇳 国内直连'],
            [{ domain: 'tnc0-bjlgy.zijieapi.com', port: 443 }, '🇨🇳 国内直连'],
            [{ domain: 'tnc3-bjlgy.zijieapi.com', port: 443 }, '🇨🇳 国内直连'],
            [{ domain: 'tnc3-aliec2.bytedance.com', port: 443 }, '🇨🇳 国内直连'],
            [{ domain: 'tnc3-alisc1.bytedance.com', port: 443 }, '🇨🇳 国内直连'],
            [{ domain: 'tnc3-bjlgy.bytedance.com', port: 443 }, '🇨🇳 国内直连'],
            [{ domain: 'tnc3-aliec2.toutiaoapi.com', port: 443 }, '🇨🇳 国内直连'],
            [{ domain: 'tnc3-alisc1.toutiaoapi.com', port: 443 }, '🇨🇳 国内直连'],
            [{ domain: 'tnc3-bjlgy.toutiaoapi.com', port: 443 }, '🇨🇳 国内直连'],
            // WeChat & WeRead (Zero FP!)
            [{ domain: 'wechatpay.cn', port: 443 }, '🇨🇳 国内直连'],
            [{ domain: 'weixin.qq.com.cn', port: 443 }, '🇨🇳 国内直连'],
            [{ domain: 'weixinbridge.com', port: 443 }, '🇨🇳 国内直连'],
            [{ domain: 'dns.weixin.qq.com', port: 443 }, '🇨🇳 国内直连'],
            [{ domain: 'aedns.weixin.qq.com', port: 443 }, '🇨🇳 国内直连'],
            [{ domain: 'wxsnsdythumb.wxs.qq.com', port: 443 }, '🇨🇳 国内直连'],
            [{ domain: 'wxa.wxs.qq.com', port: 443 }, '🇨🇳 国内直连'],
            [{ domain: 'safebrowsing.urlsec.qq.com', port: 443 }, '🇨🇳 国内直连'],
            [{ domain: 'oss.weread.qq.com', port: 443 }, '🇨🇳 国内直连'],
            [{ domain: 'gvideo.qpic.cn', port: 443 }, '🇨🇳 国内直连'],
            [{ domain: 'qlogo.cn', port: 443 }, '🇨🇳 国内直连'],
            [{ domain: 'qpic.cn', port: 443 }, '🇨🇳 国内直连'],
            // Adblock recall (real web + mobile splash ad SDKs blocked by AWAvenue Only.Ads!)
            [{ domain: 'pagead2.googlesyndication.com', port: 443 }, '🛑 广告拦截'],
            [{ domain: 'adservice.google.com', port: 443 }, '🛑 广告拦截'],
            [{ domain: 'api-access.pangolin-sdk-toutiao.com', port: 443 }, '🛑 广告拦截'],
            [{ domain: 'c2.gdt.qq.com', port: 443 }, '🛑 广告拦截'],
            // AI + Google Single-Exit
            [{ domain: 'gemini.google.com', port: 443 }, '🤖 人工智能'],
            [{ domain: 'www.google.com', port: 443 }, '🤖 人工智能'],
            [{ domain: 'accounts.google.com', port: 443 }, '🤖 人工智能'],
            [{ domain: 'www.gstatic.com', port: 443 }, '🤖 人工智能'],
            [{ domain: 'www.recaptcha.net', port: 443 }, '🤖 人工智能'],
            [{ domain: 'chatgpt.com', port: 443 }, '🤖 人工智能'],
            [{ domain: 'claude.ai', port: 443 }, '🤖 人工智能'],
            // Telegram rulesets routed directly to 🚀 节点选择 (no separate proxy group)
            [{ domain: 'web.telegram.org', port: 443 }, '🚀 节点选择'],
            [{ domain: 'kws5-1.web.telegram.org', port: 443 }, '🚀 节点选择'],
            [{ domain: 't.me', port: 443 }, '🚀 节点选择'],
            // General Overseas Fallback
            [{ domain: 'github.com', port: 443 }, '🐟 兜底'],
            [{ domain: 'api.ipify.org', port: 443 }, '🐟 兜底'],
        ];

        for (const [name, compiled] of [
            ['mrs-cn-core.ini', compiledCore],
            ['mrs-cn-lite.ini', compiledLite],
        ]) {
            for (const [query, expected] of assertions) {
                const actual = evaluateQuery(compiled, query);
                if (actual.policy !== expected) {
                    throw new Error(
                        `[${name}] Regression for ${query.domain}:${query.port}: expected "${expected}", got "${actual.policy}" (matched ${actual.matchedSource})`
                    );
                }
            }
            console.log(`✓ Semantic routing assertions (${assertions.length} checks) passed for ${name}`);
        }
    } finally {
        await fs.rm(tmpDir, { recursive: true, force: true });
    }
}

main().catch((err) => {
    console.error(`rule-watchdog failed: ${err.message}`);
    process.exitCode = 1;
});
