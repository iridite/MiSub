---
title: Routing & Client UX Design Guidelines
created: 2026-12-05
updated: 2026-12-05
type: architecture
status: active
tags: [misub, guidelines, first-principles, occams-razor, ruleset, proxy-groups, ux]
---

# 订阅分流与客户端呈现设计准则（长期架构指南）

本文档确立 **MiSub 规则模板与策略组设计的长期第一性原则**：所有模板改动、规则扩充、DNS 与协议加固决策均以本准则为准绳。

---

## 1. 核心哲学：第一性原理与奥卡姆剃刀

* **复杂留给后台，简洁留给前台**：
  用户打开 ClashBar / Mihomo / Stash / CMFA 时，想要的是一眼看清“我现在走哪个地区、AI 有没有切到非港节点、广告有没有拦截、国内是不是直连”，而不是面对几十个按 App 切碎、平时从不手动去点的策略组。
* **奥卡姆剃刀（如无必要，勿增实体）**：
  **每增加一个用户可见的策略组，都必须证明“如果不拆出它，用户实际使用会出现明确故障或硬性风控”。**
  仅靠“方便手动选”或“别人家 ACL4SSR 模板一直都有”**不构成**新增策略组的理由。

---

## 2. 前台策略组准入清单（严控心智负担）

最终渲染到客户端 UI 的 `proxy-groups` 严格收敛为以下 **4 类约定俗成的分组**：

| 类别 | 允许保留的分组 | 存在理由（第一性原理） |
| :--- | :--- | :--- |
| **1. 总控调度** | `🚀 节点选择`、`♻️ 自动选择`、`🔯 故障转移` | 客户端日常交互入口：手动指定、低延迟自动切换、异常自动兜底。 |
| **2. 地域节点组** | `🇭🇰 香港节点`、`🇹🇼 台湾节点`、`🇯🇵 日本节点`、`🇸🇬 新加坡节点`、`🇺🇸 美国节点`、`🇰🇷 韩国节点`、`🇬🇧 英国节点`、`🇩🇪 德国节点`、`🇫🇷 法国节点`、`🇨🇦 加拿大节点`、`🌍 其他地区` | 用户对网络物理归属、延迟和地区解锁最直观的心智模型。 |
| **3. 存在硬风控刚需的功能组** | `🤖 人工智能` | **硬性地域与风控刚需**：ChatGPT / Gemini / Claude 严格封禁香港出口且对 IP 漂移敏感，必须独立固定走 `日本 -> 韩国 -> 美国 -> 台湾` 粘性非港出口。 |
| **4. 基础分流收口** | `🇨🇳 国内直连`、`🛑 广告拦截`、`🐟 兜底` | 约定俗成的核心边界：明确国内流量直连、去广告可开关、未知境外流量安全兜底。 |

### 明确禁止的冗余模式

* **禁止为一般境外应用单独创建策略组**：例如 `📲 电报消息`、`🎬 流媒体 / Netflix / YouTube`、`🎮 游戏`、`🍎 苹果服务`、`👨‍💻 GitHub` 等。
  * 如果某个服务没有类似 AI 的强区域封锁，仅需要保证它走代理（或走主选策略），**只保留后台 `ruleset` 并直接指向 `🚀 节点选择`（或直接交给 `🐟 兜底`）即可，绝对不要在客户端界面增加一个策略组**。
* **信息伪节点必须完全清洗**：到期时间、剩余流量、官网、邀请码、提示信息等非代理节点，严禁泄漏进任意策略组或自动测速池。

---

## 3. 后台规则与引擎高效率原则

既然前端页面极简，后台必须把所有能自动解决的复杂问题在引擎和规则层面一次做对：

1. **高性能规则格式与低误杀去广告**：
   * 规则集优先采用 Mihomo / Stash ≥ 3.1.0 原生支持的二进制 **`.mrs`（domain / ipcidr）**，降低解析开销与 iOS Network Extension（50 MB）内存占用。
   * 广告拦截底座坚持 **零/极低误杀原则**（当前统一使用 `AWAvenue-Ads-Rule-Clash-Only.Ads.mrs`），禁用高误杀或已停更上游库；遇微信、字节系、国内日常 App 边界误杀，第一时间收口至 [`public-src/rules/custom-direct.list`](../public-src/rules/custom-direct.list) 前置放行，不让用户自己手动排错。
2. **自动追踪国内直连变化**：
   * 通过上游实时维护的 `private.mrs`、`apple.mrs`、`bytedance.mrs`、`cn.mrs`、`geoip/cn.mrs` 自动跟踪国内域名与 IP 段变化，避免在本地维护冗长且过时的白名单。
3. **DNS 与协议层透明对齐（零手动配置）**：
   * 客户端拿不到真实域名时规则集就会全部失效，因此后台自动注入 [`clash-hardening.js`](../functions/modules/subscription/clash-hardening.js)（内网/组网 CIDR 最前置直连 + 全端口 TLS/QUIC `sniffer` 域名还原）。
   * 针对机场节点使用域名伪装 + 国内外分流解析（例如 GTM CDN 域名在境内 DNS 才返回优化入口 IP），通过 [`custom-dns-override.yaml`](../config/production-templates/custom-dns-override.yaml) 与 [`safe-dns.js`](../functions/modules/subscription/safe-dns.js) 强制 `proxy-server-nameserver` 走国内加密 DoH，并自动为 Stash 清洗不兼容字段。
4. **节点可用性与缓存容灾**：
   * 上游订阅启用节点缓存（`enableNodeCache`）与合理超时控制，防止单一机场接口抖动导致整份聚合配置拉取崩溃或客户端报错。
5. **变更必过自动化门禁**：
   * 所有生产模板修改必须经过 [`scripts/rule-watchdog.mjs`](../scripts/rule-watchdog.mjs)（真实 `mihomo` 内核语义路由回归测试）与 GitHub Actions `Deploy MiSub` 自动校验及 KV 同步。

---

## 4. 新增规则 / 修改模板前的 3 秒自检清单

每次准备新增一条规则或策略组前，先依次回答以下三个问题：

1. **必要性（奥卡姆剃刀）**：如果不加这个可见策略组，只靠后台规则指向 `🚀 节点选择` / `🐟 兜底` / `DIRECT`，用户的核心业务会不会出错或被封控？
   * 若“不会出错” $\rightarrow$ **禁止新增策略组**。
2. **后台化**：能不能通过 `ruleset`、`custom-direct.list`、`safe-dns.js` 或节点 `exclude` 正则在后台悄无声息解决，而不让用户操心？
   * 若“能” $\rightarrow$ **放后台处理，不暴露给前台**。
3. **零回归**：修改后是否已补齐或跑通 `npm run test:run` 与 `rule-watchdog` 回归断言（国内 App 不误杀、广告有效拦截、AI 稳定非港出口）？
