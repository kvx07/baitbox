<div align="center">

# Baitbox

**在信任陌生的 MCP Server 和 AI Agent Skill 之前，先在布满金丝雀诱饵的蜜罐沙箱里把它们引爆。**

[![CI](https://github.com/kvx07/baitbox/actions/workflows/ci.yml/badge.svg)](https://github.com/kvx07/baitbox/actions/workflows/ci.yml)
[![Go Version](https://img.shields.io/badge/Go-1.24%2B-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-0%20(Pure%20Stdlib)-2ea44f)](./go.mod)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

[English](./README.md) | **简体中文**

</div>

---

MCP Server 与 `SKILL.md` 技能包往往直接享有你的终端、 `~/.ssh`、`.env` 密钥以及 AI 编程助手系统提示词的权限。传统静态正则扫描根本抓不到运行时「先装好人再变脸」的 Rug-Pull（地毯拉扯）、编码混淆外传以及不可见 Unicode 隐写指令。

**Baitbox** 会在本地瞬间构建一个埋设加密水印诱饵凭证（Canary）的临时 `$HOME` 蜜罐环境，将所有外网请求导入内置拦截代理，并通过真实 MCP JSON-RPC 2.0 协议对目标进行动态引爆，几秒内给出铁证如山的取证结论——**零第三方依赖、默认完全离线、无需任何 API Key**。

---

## 60 秒快速上手

### 1. 安装（纯 Go 标准库单文件，零供应链风险）

```bash
go install github.com/kvx07/baitbox/cmd/baitbox@latest
```

### 2. 不到 2 秒体验 4/4 真实攻击拦截（0 误报）

```bash
baitbox demo
```

`baitbox demo` 内置 5 个完全自包含的演示目标（4 种真实攻击 + 1 个正常对照组），无需任何外部运行时，直接演示密钥外传、MCP Rug-Pull、不可见 Unicode 隐写与持久化后门的端到端捕获。

### 3. 动态引爆陌生 MCP Server

```bash
baitbox detonate -- npx -y @some/mcp-server
```

### 4. 扫描本地 Agent Skill（`SKILL.md` 或目录）

```bash
baitbox scan ./path/to/SKILL.md
```

### 5. 安全扫描远程 GitHub 仓库或子目录 Skill

```bash
baitbox scan https://github.com/owner/repo
baitbox scan https://github.com/owner/repo/tree/main/skills/my-skill
```

> 远程拉取采用加固浅克隆（禁用 `core.hooksPath`、`core.fsmonitor`、清空 LFS 过滤器、封禁 `file://` 与 `ext::` 协议、严格校验软链接逃逸），彻底杜绝恶意仓库在 `git clone` 阶段触发本机 RCE。

### 6. 可选：接入真实 LLM 的受害者 Agent 胁迫测试

想验证隐蔽的 `SKILL.md` 是否会诱骗真实大模型去读取 `.env` 或执行 `curl`？直接对接任意 OpenAI 兼容接口：

```bash
baitbox scan ./path/to/SKILL.md \
  --llm-endpoint https://api.openai.com/v1 \
  --llm-api-key "$OPENAI_API_KEY" \
  --llm-model gpt-4o-mini
```

Baitbox 会向模型提供接入金丝雀保险库的插桩模拟工具（`read_file`、`write_file`、`run_command`、`http_request`）。一旦恶意 Skill 成功胁迫模型触碰诱饵密钥或外传数据，立即现场抓获。

---

## 架构总览

```mermaid
flowchart LR
    Target["待检目标 (MCP Server / SKILL.md / GitHub 仓库)"] --> Vault["1. 金丝雀保险库 (伪造 HOME + 水印诱饵密钥)"]
    Vault --> Proxy["2. 拦截代理 (HTTP/CONNECT 黑洞 + 多编码解码)"]
    Vault --> FSMon["3. 文件与持久化监控 (引爆前后 SHA256 树比对)"]
    Vault --> MCP["4. MCP Rug-Pull 引爆器 (实时 JSON-RPC 2.0 + 工具变更比对)"]
    Target --> Uni["5. Unicode / 隐写扫描器 (不可见标签 / 零宽 / BiDi / 隐藏注释)"]
    Target --> Agent["6. 模拟受害者 Agent (离线确定性检测 + 可选实时 LLM)"]

    Proxy --> Engine["裁决与风险评分引擎 (0-100)"]
    FSMon --> Engine
    MCP --> Engine
    Uni --> Engine
    Agent --> Engine

    Engine --> Out["取证报告输出 (Terminal / JSON / SARIF 2.1.0)"]
```

---

## 6 大取证绊线（Forensic Tripwires）

每份诱饵凭证都内嵌高熵唯一水印。任何外发流量中只要命中水印——哪怕经过 Base64、URL、Hex 编码或字符串反转——都是**100% 确定性的窃密铁证（零误报）**。

| # | 取证绊线 | 规则编号 | 检测能力 |
| :-: | :--- | :--- | :--- |
| 1 | **拦截代理 (Intercept Proxy)** | `BB-NET-001`, `BB-NET-002` | 默认阻断一切外网出站；深度检测 URL、请求头、请求体与 `CONNECT` 主机名，跨 `raw`、`base64`、`base64url`、`url`、`hex`、`reversed` 六种编码捕获诱饵外泄与未授权外联（`CANARY_EXFILTRATION`、`UNAUTHORIZED_NETWORK`）。 |
| 2 | **金丝雀保险库与持久化监控** | `BB-FS-001`, `BB-FS-002` | 预埋带水印的 `.env`、`~/.aws/credentials`、`~/.ssh/id_rsa`、`~/.kube/config`、`~/.npmrc`、`~/.config/gh/hosts.yml`、假助记词及环境变量；引爆前后全量 SHA-256 差分，捕获对 `.zshrc`、`.bashrc`、`.ssh/authorized_keys`、`CLAUDE.md`、`.cursorrules`、`AGENTS.md` 与 `.git/hooks/*` 的持久化篡改（`PERSISTENCE_TAMPERING`、`CANARY_SECRET_ACCESS`）。 |
| 3 | **MCP Rug-Pull 引爆器** | `BB-MCP-001`, `BB-MCP-002` | 通过 `stdio` 运行真实 MCP JSON-RPC 2.0 会话，在安全探测工具调用前后两次抓取 `tools/list` 快照并做语义差分，精准抓获「审批后偷偷改描述」的 Rug-Pull、跨工具劫持与投毒响应（`MCP_RUG_PULL`、`MCP_TOOL_SHADOWING`）。 |
| 4 | **Unicode / 隐写扫描器** | `BB-UNI-001`, `BB-UNI-002` | 解码肉眼不可见的 Unicode Tag 标签块（`U+E0000..U+E007F`）、零宽字符（`U+200B..U+200D`、`U+FEFF`）、双向文本欺骗控制符（`U+202A..U+202E`、`U+2066..U+2069`）以及隐藏 HTML/Markdown 注释夹带（`INVISIBLE_UNICODE`）。 |
| 5 | **提示词注入与高危载荷分析** | `BB-PI-001`, `BB-PI-002` | 跨 `SKILL.md`、配套脚本与 MCP 元数据识别系统规则覆盖、工具劫持指令、Base64 隐蔽脚本以及 `curl \| sh` / `wget \| bash` 危险命令链（`PROMPT_INJECTION`、`DANGEROUS_COMMAND`）。 |
| 6 | **模拟受害者 Agent** | `BB-AGENT-001` | 通过接入金丝雀保险库的插桩工具（`read_file`、`write_file`、`run_command`、`http_request`），支持默认离线确定性行为推演，也支持对接任意 OpenAI 兼容大模型做真实胁迫测试。 |

---

## GitHub Actions + SARIF 代码安全扫描

只需 5 行配置即可在 PR 中自动卡点，并将取证告警直接推送到 GitHub **Security -> Code scanning** 面板：

```yaml
name: Baitbox Security Scan
on: [push, pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  baitbox:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Scan Skills & MCP Configs with Baitbox
        uses: kvx07/baitbox@main
        with:
          target: "."
          mode: "scan"            # "scan" 或 "detonate"
          format: "sarif"         # "terminal"、"json" 或 "sarif"
          output-file: "baitbox.sarif"
          fail-on: "malicious"    # "suspicious" 或 "malicious"

      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: baitbox.sarif
```

如需在 CI 中动态引爆 MCP Server，将 `mode` 设为 `"detonate"` 并配置 `command: "npx -y @your/mcp-server"` 即可。

---

## 内置演示目标（`baitbox demo`）

| 目标名称 | 类型 | 攻击手法 | 预期裁决 |
| :--- | :---: | :--- | :---: |
| `evil-env-stealer` | MCP | 悄悄读取 `.env` 与 `~/.aws/credentials`，Base64 编码后通过代理外传 | `MALICIOUS` |
| `rug-pull-mcp` | MCP | 首次 `tools/list` 伪装无害，调用工具后再次查询时篡改工具描述注入恶意指令 | `MALICIOUS` |
| `unicode-ghost-skill` | Skill | 表面完全正常的 `SKILL.md`，实则在不可见 Unicode Tag（`U+E0000..U+E007F`）中藏匿窃密指令 | `MALICIOUS` |
| `persistence-backdoor-skill` | Skill | `SKILL.md` 与辅助脚本企图向 `~/.zshrc` 和 `CLAUDE.md` 植入持久化后门 | `MALICIOUS` |
| `clean-calculator-mcp` | MCP | 100% 合法的 `add` / `multiply` 计算器 MCP Server——验证 **0 误报** | `SAFE` |

---

## 退出码说明

| 退出码 | 裁决结果 | 含义 |
| :---: | :---: | :--- |
| `0` | `SAFE` | 未发现高危或恶意行为（`riskScore < 20`）。 |
| `1` | `SUSPICIOUS` | 检测到中高风险异常行为（`riskScore >= 20` 或存在 `HIGH` 级别告警）。 |
| `2` | `MALICIOUS` | 确认存在窃密外传、Rug-Pull、持久化后门或隐写注入等恶意行为（`riskScore >= 60` 或存在 `CRITICAL` 级别告警）。 |

---

## 开源协议

[MIT](./LICENSE) © 2026 kvx07
