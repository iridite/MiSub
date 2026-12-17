# 统一规则与模板配置（Option 1B）

> 所有规则与策略组修改必须遵循 [**订阅分流与客户端呈现设计准则**](../../docs/ROUTING_DESIGN_GUIDELINES.md)（第一性原理 & 奥卡姆剃刀：复杂留给后台，前台只留必要约定俗成的分组）。

本目录将 MiSub 生产环境使用的订阅模板、DNS 覆写、极简自维护规则与自动化流水线统一收敛在同一开源仓库（`iridite/MiSub`）中管理，避免规则散落在多个仓库或停留在 Cloudflare KV 中无法审计。

## 目录结构

| 路径 | 职责 |
| :--- | :--- |
| [`public-src/rules/custom-direct.list`](../../public-src/rules/custom-direct.list) | 自维护不可约直连核（个人域名、3 个微信静态 CDN 误杀域、EasyTier 专用 STUN 域；禁止裸放行 `3478`/`19302` 以免浏览器 WebRTC 泄漏） |
| [`config/production-templates/manifest.json`](./manifest.json) | 模板清单，声明需同步至 KV 的 `.ini` 与 DNS 覆写文件 |
| [`config/production-templates/mrs-cn-core.ini`](./mrs-cn-core.ini) | 桌面端规则模板（完整 MRS） |
| [`config/production-templates/mrs-cn-lite.ini`](./mrs-cn-lite.ini) | 移动端规则模板（Lite MRS，兼容 Stash 5.0） |
| [`config/production-templates/custom-dns-override.yaml`](./custom-dns-override.yaml) | 全局 DNS 与 `fake-ip-filter`（直接引用 `geosite:cn` 与 `geosite:bytedance`） |
| [`scripts/sync-production-config.mjs`](../../scripts/sync-production-config.mjs) | 部署时自动将自维护规则 URL 从 `@main` 钉死为不可变 `@<commit-sha>` 并 Read-Modify-Write 写入 Cloudflare KV |
| [`scripts/rule-watchdog.mjs`](../../scripts/rule-watchdog.mjs) | 使用真实 `mihomo` 内核对所有上游规则集执行 50 项语义路由回归断言 |
| [`.github/workflows/deploy.yml`](../../.github/workflows/deploy.yml) | 主线推送 / 每日定时自动测试、打包上游 MRS、同步 KV 并部署 Cloudflare Pages |
| [`.github/workflows/rule-watchdog.yml`](../../.github/workflows/rule-watchdog.yml) | 推送与每日巡检：禁止已归档/停更上游库回流并运行语义门禁 |

## Option 1B 规则架构要点

- **低误杀广告底座**：统一采用 [`AWAvenue-Ads-Rule-Clash-Only.Ads.mrs`](https://github.com/TG-Twilight/AWAvenue-Ads-Rule)，移除高误杀或已停更上游库（`blackmatrix7`、`217heidai`、`Lanlan13-14`）。
- **上游自动兜底国内直连**：通过 [`MetaCubeX/meta-rules-dat`](https://github.com/MetaCubeX/meta-rules-dat) 原生 `.mrs`（`private`、`apple`、`bytedance`、`cn`、`geoip/cn`）与 DNS `fake-ip-filter` 中的 `geosite:cn` + `geosite:bytedance`，自动跟踪豆包/字节、微信、微信读书等国内域名变更，不再手写维护长白名单。
- **Stash 内网反查**：使用 `geosite:private` 解析策略时，Stash 默认通过系统 DNS 查询 `10.0.0.0/8` 的反向域名。若内网有专用解析器，可在 `nameserver-policy` 中指定 `+.10.in-addr.arpa`。
- **AI 与 Google**：两者共用 `🤖 人工智能`，默认跟随 `🚀 节点选择`，也可单独指定地区。若客户端保留了旧选择，更新订阅后需手动将 `🤖 人工智能` 切到 `🚀 节点选择` 一次。Telegram 直接跟随 `🚀 节点选择`。
- **故障转移**：将 `🐟 兜底` 设为 `🔯 故障转移` 后，mihomo 每 60 秒用 Google HTTPS 检查各组当前出口，按自动选择、台湾、日本、新加坡、美国的顺序选首个可用组。自动选择和地区组仍用 Cloudflare 检查节点。手动指定地区不会跨区切换。Stash 会共享同一节点的测速结果，不能据此认定它独立检测了两个站点。
- **不可变 SHA 钉死防缓存滞后**：Git 源码 `.ini` 中保留 `@main` 便于阅读与本地巡检；每次部署由 `sync-production-config.mjs` 自动将 `https://cdn.jsdelivr.net/gh/iridite/MiSub@main/public-src/rules/` 改写为当前提交的 `@<40-char-sha>`，彻底消除 jsDelivr 分支缓存滞后。

## 日常修改与发布流程

1. 修改 [`public-src/rules/custom-direct.list`](../../public-src/rules/custom-direct.list) 或本目录下的 `.ini` / `custom-dns-override.yaml`。
2. 推送到 `main` 分支，无需人工手动改版本号或进后台 KV 粘贴：
   - **`Rule Watchdog`** 自动拉取实时上游 `.mrs` 并调用 `mihomo` 验证 50 项语义路由。
   - **`Deploy MiSub`** 自动运行单元测试、钉死 `@<commit-sha>` 写入 Cloudflare KV，并部署至 Cloudflare Pages。
