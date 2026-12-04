#!/usr/bin/env node
/**
 * Sync versioned production rule templates and customDnsOverride from Git
 * (`config/production-templates/`) into Cloudflare KV (`misub_rule_templates_v1`
 * and `worker_settings_v1`) using read-modify-write so unrelated KV fields stay intact.
 */
import { execFileSync } from 'node:child_process';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const TPL_DIR = path.join(ROOT, 'config/production-templates');

const ACCOUNT_ID = process.env.CLOUDFLARE_ACCOUNT_ID?.trim();
const KV_ID = process.env.MISUB_KV_ID?.trim();
const API_TOKEN = process.env.CLOUDFLARE_API_TOKEN?.trim();
const API_KEY = process.env.CLOUDFLARE_API_KEY?.trim();
const API_EMAIL = process.env.CLOUDFLARE_EMAIL?.trim();

const SELF_MAIN_RULES_PREFIX = 'https://cdn.jsdelivr.net/gh/iridite/MiSub@main/public-src/rules/';

/**
 * Resolve the immutable 40-char commit SHA used to pin self-hosted jsDelivr rule URLs.
 */
function resolveCommitSha() {
    const envSha = process.env.GITHUB_SHA?.trim();
    const sha = envSha || execFileSync('git', ['rev-parse', 'HEAD'], { cwd: ROOT, encoding: 'utf8' }).trim();
    if (!/^[0-9a-f]{40}$/i.test(sha)) {
        throw new Error(`Invalid commit SHA resolved for rule URL pinning: "${sha}"`);
    }
    return sha;
}

/**
 * Rewrite mutable `@main` self-hosted rule URLs to an immutable commit SHA so jsDelivr never serves stale branch caches.
 */
function pinSelfRuleUrls(content, commitSha) {
    const pinnedPrefix = `https://cdn.jsdelivr.net/gh/iridite/MiSub@${commitSha}/public-src/rules/`;
    return content.replaceAll(SELF_MAIN_RULES_PREFIX, pinnedPrefix);
}

function buildAuthHeaders() {
    if (API_TOKEN) {
        return { Authorization: `Bearer ${API_TOKEN}` };
    }
    if (API_KEY && API_EMAIL) {
        return {
            'X-Auth-Key': API_KEY,
            'X-Auth-Email': API_EMAIL,
        };
    }
    throw new Error(
        'Missing Cloudflare credentials: set CLOUDFLARE_API_TOKEN or CLOUDFLARE_API_KEY + CLOUDFLARE_EMAIL'
    );
}

function kvUrl(key) {
    return `https://api.cloudflare.com/client/v4/accounts/${ACCOUNT_ID}/storage/kv/namespaces/${KV_ID}/values/${encodeURIComponent(key)}`;
}

async function kvGetJson(key, headers, fallbackValue) {
    const res = await fetch(kvUrl(key), { headers });
    if (res.status === 404) return fallbackValue;
    if (!res.ok) {
        throw new Error(`KV GET ${key} failed: HTTP ${res.status} ${await res.text()}`);
    }
    const text = await res.text();
    if (!text.trim()) return fallbackValue;
    return JSON.parse(text);
}

async function kvPutJson(key, value, headers) {
    const res = await fetch(kvUrl(key), {
        method: 'PUT',
        headers: {
            ...headers,
            'Content-Type': 'application/json',
        },
        body: JSON.stringify(value),
    });
    if (!res.ok) {
        throw new Error(`KV PUT ${key} failed: HTTP ${res.status} ${await res.text()}`);
    }
}

async function main() {
    if (!ACCOUNT_ID || !KV_ID) {
        throw new Error('Missing CLOUDFLARE_ACCOUNT_ID or MISUB_KV_ID');
    }
    const headers = buildAuthHeaders();
    const commitSha = resolveCommitSha();
    const manifest = JSON.parse(await fs.readFile(path.join(TPL_DIR, 'manifest.json'), 'utf8'));
    const nowIso = new Date().toISOString();
    console.log(`Pinning self-hosted rule URLs to commit ${commitSha}`);

    // 1. Read-modify-write misub_rule_templates_v1
    const existingTemplates = await kvGetJson('misub_rule_templates_v1', headers, []);
    const templatesById = new Map(
        (Array.isArray(existingTemplates) ? existingTemplates : []).map((t) => [t.id, t])
    );

    const orderedIds = [];
    for (const meta of manifest.templates) {
        const rawContent = (await fs.readFile(path.join(TPL_DIR, meta.file), 'utf8')).trim();
        const content = pinSelfRuleUrls(rawContent, commitSha);
        const prev = templatesById.get(meta.id) || {};
        templatesById.set(meta.id, {
            ...prev,
            id: meta.id,
            name: meta.name,
            description: meta.description,
            type: 'ini',
            content,
            enabled: meta.enabled !== false,
            createdAt: prev.createdAt || meta.createdAt || nowIso,
            updatedAt: nowIso,
        });
        orderedIds.push(meta.id);
    }

    // Preserve any non-manifest custom templates after the managed ones
    const mergedTemplates = [
        ...orderedIds.map((id) => templatesById.get(id)),
        ...(Array.isArray(existingTemplates)
            ? existingTemplates.filter((t) => !orderedIds.includes(t.id))
            : []),
    ];
    await kvPutJson('misub_rule_templates_v1', mergedTemplates, headers);
    console.log(`Synced misub_rule_templates_v1: ${orderedIds.join(', ')}`);

    // 2. Read-modify-write worker_settings_v1 (only customDnsOverride)
    const dnsOverride = (
        await fs.readFile(path.join(TPL_DIR, manifest.dnsOverrideFile), 'utf8')
    ).trim();
    const existingSettings = await kvGetJson('worker_settings_v1', headers, {});
    const updatedSettings = {
        ...(existingSettings && typeof existingSettings === 'object' ? existingSettings : {}),
        customDnsOverride: dnsOverride,
    };
    await kvPutJson('worker_settings_v1', updatedSettings, headers);
    console.log(`Synced worker_settings_v1.customDnsOverride (${dnsOverride.length} bytes)`);

    // 3. Purge jsDelivr @main cache & warm the immutable @<sha> custom-direct.list URL (best-effort)
    try {
        const purgeRes = await fetch(
            'https://purge.jsdelivr.net/gh/iridite/MiSub@main/public-src/rules/custom-direct.list',
            { signal: AbortSignal.timeout(10_000) }
        );
        console.log(`jsDelivr purge HTTP ${purgeRes.status}`);
    } catch (err) {
        console.warn(`Warning: jsDelivr purge failed (non-fatal): ${err.message}`);
    }

    try {
        const pinnedUrl = `https://cdn.jsdelivr.net/gh/iridite/MiSub@${commitSha}/public-src/rules/custom-direct.list`;
        const warmRes = await fetch(pinnedUrl, { signal: AbortSignal.timeout(10_000) });
        if (warmRes.ok) {
            const text = await warmRes.text();
            const ruleLines = text
                .split(/\r?\n/)
                .filter((line) => line.trim() && !line.trim().startsWith('#')).length;
            console.log(`jsDelivr pinned URL HTTP ${warmRes.status} (${ruleLines} rules)`);
        } else {
            console.warn(`Warning: jsDelivr pinned URL returned HTTP ${warmRes.status} (non-fatal)`);
        }
    } catch (err) {
        console.warn(`Warning: jsDelivr pinned URL warm/check failed (non-fatal): ${err.message}`);
    }
}

main().catch((err) => {
    console.error(`sync-production-config failed: ${err.message}`);
    process.exitCode = 1;
});
