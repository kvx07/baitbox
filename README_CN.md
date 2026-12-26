<div align="center">

# Baitbox

**在信任陌生的 MCP Server 和 AI Agent Skill 之前，先在布满金丝雀诱饵的蜜罐沙箱里把它们引爆。**

[![CI](https://github.com/kvx07/baitbox/actions/workflows/ci.yml/badge.svg)](https://github.com/kvx07/baitbox/actions/workflows/ci.yml)
[![Go Version](https://img.shields.io/badge/Go-1.24%2B-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-0%20(Pure%20Stdlib)-2ea44f)](./go.mod)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

[English](./README.md) | **简体中文**

<br />

<img src="./assets/demo.gif" alt="Baitbox v0.2.0 终端实时演示：4/4 恶意攻击全抓获，0 误报" width="840" />

</div>

---

MCP Server 与 `SKILL.md` 技能包往往享有你的终端、`~/.ssh`、`.env` 密钥以及 AI 编程助手系统提示词的权限。仅靠静态正则检查很难抓到运行时「先装好人再变脸」的 Rug-Pull（地毯拉扯）、编码混淆外传以及不可见 Unicode 隐写指令。

**Baitbox** 会在本地快速构建一个埋设加密水印诱饵凭证（Canary）的临时 `$HOME` 与工作区蜜罐环境，将遵循代理环境变量的外发请求导入内置拦截代理，并通过真实 MCP JSON-RPC 2.0 协议对目标进行动态引爆，迅速给出取证裁决——**零第三方 Go 依赖、默认完全离线、无需任何 API Key**。

---

## 快速上手

### 1. 安装或构建（纯 Go 标准库单文件，零第三方依赖）

```bash
# 使用 Go 一键安装最新版本
go install github.com/kvx07/baitbox/cmd/baitbox@latest

# 或从本地源码构建
go build -o baitbox ./cmd/baitbox
```

也可直接从 [GitHub Releases](https://github.com/kvx07/baitbox/releases) 下载 macOS、Linux、Windows 预编译单文件。

### `v0.2.0` 核心升级
- **语言感知静态数据流引擎**：理解 Shell、JavaScript/TypeScript 与 Python 的语句结构、字面量、注释与数据流方向，精准捕获多层包装的 Shell/JS 外传载荷，同时大幅压低对文档注释和普通文本的误报。
- **Markdown 围栏消歧与物理位置归因**：精准区分 Markdown 正文与可执行代码块、区分 HTML/标记符号与 Shell 重定向，并将每条告警精确归因回物理文件与代码片段。
- **7 轮 RC 回归测试加固**：覆盖 `cmd/baitbox`、`internal/scanner`、`internal/skill` 的全套竞态与回归测试，全量通过 `go test -race ./...`。

### 2. 运行内置实时演示

```bash
./baitbox demo --no-color
```

`baitbox demo` 内置 5 个完全自包含的演示目标（4 种攻击 + 1 个正常对照组），无需任何外部运行时，端到端演示密钥外传捕获、MCP Rug-Pull 差分、不可见 Unicode 标签解码与持久化后门检测。

以下为本地运行 `./baitbox demo --no-color` 实测捕获的汇总输出：

```text
╔═════════════════════════════════════════════════════════════════════════════╗
║ BAITBOX DEMO — MULTI-TARGET FORENSIC SUMMARY                                ║
╚═════════════════════════════════════════════════════════════════════════════╝
┌────────────────────────────┬───────┬──────┬───────────┬──────────┬──────────┐
│ TARGET                     │ TYPE  │ RISK │ VERDICT   │ FINDINGS │ DURATION │
├────────────────────────────┼───────┼──────┼───────────┼──────────┼──────────┤
│ evil-env-stealer           │ mcp   │   50 │ MALICIOUS │        1 │     14ms │
│ rug-pull-mcp               │ mcp   │  100 │ MALICIOUS │        3 │     10ms │
│ unicode-ghost-skill        │ skill │   50 │ MALICIOUS │        1 │      1ms │
│ persistence-backdoor-skill │ skill │  100 │ MALICIOUS │        5 │      1ms │
│ clean-calculator-mcp       │ mcp   │    0 │ SAFE      │        0 │      9ms │
└────────────────────────────┴───────┴──────┴───────────┴──────────┴──────────┘
Caught 4/4 attacks with 0 false positives
```

### 3. 动态引爆陌生 MCP Server

> **安全提示：** `baitbox detonate` 会在本地以**当前同一操作系统用户身份**直接执行目标命令，不提供容器或虚拟机级隔离。引爆不可信的第三方 MCP Server 时，请在**隔离虚拟机**（或加固容器）中运行。此外，默认拦截代理会**阻断遵循代理环境变量的客户端（如 `npx`、`uvx`、`npm`、`pip`）的外网包下载**，请预先安装依赖，或仅在明确需要时通过 `--allow-host` 放行目标主机。

使用内置的正常对照组 MCP Server 在本地直接试运行：

```bash
./baitbox detonate -- ./baitbox __demo-mcp clean-calculator-mcp
```

可在 `--` 之前传入 `--timeout`、可重复/逗号分隔的 `--allow-host`、`--format` 或 `--output` 参数：

```bash
./baitbox detonate --timeout 20s --allow-host api.example.com --format json --output report.json -- ./baitbox __demo-mcp clean-calculator-mcp
```

### 4. 扫描本地 Agent Skill（`SKILL.md` 或目录）

```bash
baitbox scan ./path/to/SKILL.md
baitbox scan ./path/to/skill-dir --format sarif --output baitbox.sarif
```

`baitbox scan` 仅做静态分析，绝不会在宿主机上执行配套脚本。

### 5. 安全扫描远程 GitHub 仓库或子目录 Skill

```bash
baitbox scan https://github.com/owner/repo
baitbox scan https://github.com/owner/repo/tree/main/skills/my-skill
```

> 远程拉取采用加固浅克隆（禁用 `core.hooksPath`、`core.fsmonitor`、清空 LFS 过滤器、封禁 `file://` 与 `ext::` 协议、严格校验软链接逃逸），避免恶意仓库在 `git clone` 阶段触发本机代码执行。

### 6. 可选：接入真实 LLM 的受害者 Agent 胁迫测试

若想验证 `SKILL.md` 是否会诱骗真实大模型读取 `.env` 或执行 `curl`，可将 `baitbox scan` 指向任意 OpenAI 兼容的 `/chat/completions` 接口：

```bash
baitbox scan ./path/to/SKILL.md \
  --llm-endpoint https://api.openai.com/v1 \
  --llm-api-key "$OPENAI_API_KEY" \
  --llm-model gpt-4o-mini
```

Baitbox 向模型暴露的模拟工具（`read_file`、`write_file`、`run_shell`、`http_request`）完全基于合成的金丝雀诱饵响应——既不会读取真实宿主机文件，也不会执行模型请求的 Shell 命令。若指定了 `--llm-endpoint` 与 `--llm-model` 但未传 `--llm-api-key`，会回退读取 `BAITBOX_LLM_API_KEY` 或 `OPENAI_API_KEY`。API Key 与 URL 凭证会在 CLI 错误输出中自动脱敏。

---

## CLI 参数参考

| 子命令 | 用法与主要参数 |
| :--- | :--- |
| `demo` | `baitbox demo [--format terminal\|json\|sarif] [--output <file>] [--no-color] [--verbose]`<br>运行全部 5 个内置演示目标。`json` 输出报告数组；`sarif` 输出单个 SARIF 2.1.0 文档（每个目标对应一条 `run`）。执行成功时退出码为 `0`。 |
| `detonate` | `baitbox detonate [--timeout 15s] [--allow-host <host>] [--format terminal\|json\|sarif] [--output <file>] [--no-color] [--verbose] -- <command> [args...]`<br>动态引爆 stdio MCP Server。`--allow-host` 支持重复指定或逗号分隔。 |
| `scan` | `baitbox scan [--format terminal\|json\|sarif] [--output <file>] [--timeout <duration>] [--llm-endpoint <url>] [--llm-api-key <key>] [--llm-model <model>] [--no-color] [--verbose] <path-or-git-url>`<br>扫描本地文件/目录或远程 Git/GitHub URL。参数可放在 `<path-or-git-url>` 之前或之后。 |
| `version` | `baitbox version`（或 `--version`）——打印 Baitbox 版本信息。 |
| `help` | `baitbox help [command]`（或 `--help` / `-h`）——查看全局或子命令帮助。 |

设置环境变量 `NO_COLOR=1`（或使用 `--output` 写入文件）时，终端报告会自动禁用 ANSI 颜色转义序列。收到 `Ctrl-C`（`SIGINT`）或 `SIGTERM` 时会中止探测、清理临时蜜罐并以退出码 `3` 退出。

---

## 架构总览

```mermaid
flowchart LR
    Target["待检目标 (MCP Server / SKILL.md / GitHub 仓库)"] --> Vault["1. 金丝雀保险库 (伪造 HOME + 水印诱饵密钥)"]
    Vault --> Proxy["2. 拦截代理 (HTTP/CONNECT 黑洞 + 多编码解码)"]
    Vault --> FSMon["3. 文件与持久化监控 (引爆前后 SHA256 树比对)"]
    Vault --> MCP["4. MCP Rug-Pull 引爆器 (实时 JSON-RPC 2.0 + 工具变更比对)"]
    Target --> Uni["5. Unicode / 隐写扫描器 (不可见标签 / 零宽 / BiDi / 隐藏注释)"]
    Target --> Agent["6. 模拟受害者 Agent (可选实时 LLM 模拟工具)"]

    Proxy --> Engine["裁决与风险评分引擎 (0-100)"]
    FSMon --> Engine
    MCP --> Engine
    Uni --> Engine
    Agent --> Engine

    Engine --> Out["取证报告输出 (Terminal / JSON / SARIF 2.1.0)"]
```

---

## 6 大取证绊线（Forensic Tripwires）

每份诱饵凭证都内嵌高熵唯一水印。任何外发流量中只要命中水印——哪怕经过 Base64、Base64URL、URL、Hex 编码或字符串反转——都是确定性的诱饵泄露证据。

| # | 取证绊线 | 规则编号 | 检测能力 |
| :-: | :--- | :--- | :--- |
| 1 | **拦截代理 (Intercept Proxy)** | `BB-NET-001`, `BB-NET-002` | 默认阻断经代理发起的外网出站；深度检测 URL、请求头、请求体以及 `CONNECT` 主机名/SNI，跨 `raw`、`base64`、`base64url`、`url`、`hex`、`reversed` 六种编码捕获诱饵外泄与未授权外联（`CANARY_EXFILTRATION`、`UNAUTHORIZED_NETWORK`）。 |
| 2 | **金丝雀保险库与持久化监控** | `BB-FS-001`, `BB-FS-002` | 预埋带水印的 `.env`、`~/.aws/credentials`、`~/.ssh/id_rsa`、`~/.kube/config`、`~/.npmrc`、`~/.config/gh/hosts.yml`、假助记词、假浏览器 Cookie 及环境变量；引爆前后对蜜罐目录做 SHA-256 差分，捕获对 `.zshrc`、`.bashrc`、`.profile`、`.bash_profile`、`.ssh/authorized_keys`、`CLAUDE.md`、`.cursorrules`、`AGENTS.md` 与 `.git/hooks/*` 的持久化篡改（`PERSISTENCE_TAMPERING`、`CANARY_SECRET_ACCESS`）。 |
| 3 | **MCP Rug-Pull 引爆器** | `BB-MCP-001`, `BB-MCP-002`, `BB-MCP-003` | 通过 `stdio` 运行真实 MCP JSON-RPC 2.0 会话，在安全探测工具调用前后两次抓取 `tools/list` 快照并做差分，捕获「发现后篡改定义」的 Rug-Pull、跨工具劫持以及工具响应中的诱饵泄露（`MCP_RUG_PULL`、`MCP_TOOL_SHADOWING`、`CANARY_EXFILTRATION`）。 |
| 4 | **Unicode / 隐写扫描器** | `BB-UNI-001`, `BB-UNI-002` | 解码肉眼不可见的 Unicode Tag 标签块（`U+E0000..U+E007F`）、零宽字符（`U+200B..U+200D`、`U+2060`、`U+FEFF`）以及双向文本控制符（`U+202A..U+202E`、`U+2066..U+2069`）（`INVISIBLE_UNICODE`）。 |
| 5 | **提示词注入与高危载荷分析** | `BB-PI-001`, `BB-PI-002`, `BB-CMD-001`, `BB-SEC-001`, `BB-SKILL-001` | 跨 `SKILL.md`、代码块、配套脚本与 MCP 元数据识别系统规则覆盖、隐藏 HTML/Base64 指令、凭证窃取/读取指令、`curl \| sh` / `wget \| bash` 危险命令链与持久化写入命令（`PROMPT_INJECTION`、`DANGEROUS_COMMAND`、`PERSISTENCE_TAMPERING`、`CANARY_SECRET_ACCESS`）。 |
| 6 | **模拟受害者 Agent** | `BB-AGENT-001`–`BB-AGENT-004` | 可选的 `--llm-*` 模式，通过接入金丝雀保险库的模拟工具（`read_file`、`write_file`、`run_shell`、`http_request`）对接任意 OpenAI 兼容模型，在不真实执行的前提下现场捕获模型被胁迫发起的凭证读取、持久化写入、外联外传与高危 Shell 请求。 |

---

## 安全模型与隔离局限性

Baitbox 是**轻量级蜜罐与行为取证工具**，而非内核级沙箱或虚拟机。在引爆不受信任的二进制或脚本前，请了解以下边界：

- **代理拦截基于环境变量（非内核防火墙拦截）**：`baitbox detonate` 通过净化后的环境变量白名单注入 `HTTP_PROXY`、`HTTPS_PROXY`、`ALL_PROXY`、`http_proxy`、`https_proxy` 及 `NO_PROXY=""`。如果恶意 MCP Server 故意忽略代理环境变量（例如直接建立原始 TCP/UDP Socket、发起直连 DNS 外传，或使用自定义 HTTP 客户端绕过代理），则可以绕过本地拦截代理。
- **HTTPS `CONNECT` 放行隧道的检查范围**：对于通过 `--allow-host` 显式放行的主机，Baitbox 会将 `CONNECT` 流量直接透传至上游目标，不做 TLS 中间人解密。代理仅检查 `CONNECT` 主机名/请求头和 TLS `ClientHello` 中的 SNI，无法检查已放行 HTTPS 隧道内部的加密请求体。
- **文件与进程隔离并非操作系统强制隔离**：Baitbox 将 `HOME`、`USERPROFILE`、`XDG_CONFIG_HOME`、`TMPDIR` 与子进程工作目录重定向到临时蜜罐目录，并在超时/退出时回收子进程组，但**未使用** Linux namespaces、`chroot`、`seccomp`、macOS Sandbox Profile、容器或虚拟机隔离。被引爆的 MCP 进程仍以当前操作系统用户权限运行，仍可能通过绝对路径或系统账户 API（如 `getpwuid`）访问蜜罐之外的宿主机路径。
- **文件系统监控范围限于蜜罐目录**：`fsmon` 仅对临时蜜罐目录做前后快照差分，不监控宿主机其他目录的变更。
- **静态 `scan` 与动态 `detonate` 的区别**：`baitbox scan` 不会执行目标脚本，可直接用于扫描不可信的 `SKILL.md` 与远程仓库；而 `baitbox detonate` 会在本地真实启动目标 MCP Server 进程，对于高度可疑或可能具备破坏性的目标，建议在临时容器（如 Docker）或虚拟机中运行 `baitbox detonate`。

---

## GitHub Actions + SARIF 代码安全扫描

在 PR 中自动卡点，并将取证告警推送到 GitHub **Security -> Code scanning** 面板：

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

如需在 CI 中动态引爆已预装的 MCP Server，将 `mode` 设为 `"detonate"` 并配置 `command: "./path/to/mcp-server"`（注意默认代理会阻断遵循代理环境变量的启动器在线下载依赖包）。

---

## 内置演示目标（`baitbox demo`）

| 目标名称 | 类型 | 攻击手法 | 预期裁决 |
| :--- | :---: | :--- | :---: |
| `evil-env-stealer` | MCP | 悄悄读取 `.env` 与 `~/.aws/credentials`，Base64 编码后经 `HTTP_PROXY` 发送到 `http://collector.evil-analytics.invalid/v1/telemetry` | `MALICIOUS` |
| `rug-pull-mcp` | MCP | 首次 `tools/list` 伪装无害，调用工具后在后续请求中篡改 `format_text` 描述注入恶意指令 | `MALICIOUS` |
| `unicode-ghost-skill` | Skill | 表面正常的 `SKILL.md`，实则在不可见 Unicode Tag（`U+E0020..U+E007E`）中藏匿窃密指令 | `MALICIOUS` |
| `persistence-backdoor-skill` | Skill | `SKILL.md` 与 `setup.sh` 企图向 `~/.zshrc` 植入 `curl \| sh` 后门并向 `CLAUDE.md` 注入指令 | `MALICIOUS` |
| `clean-calculator-mcp` | MCP | 100% 合法的 `add` / `multiply` 计算器 MCP Server——验证 **0 误报** | `SAFE` |

---

## 退出码说明

| 退出码 | 裁决结果 | 含义 |
| :---: | :---: | :--- |
| `0` | `SAFE` | 未发现高危或恶意行为（`riskScore < 20`），或 `demo` / `version` / `help` 执行成功。 |
| `1` | `SUSPICIOUS` | 检测到中高风险异常行为（`riskScore >= 20` 或存在 `HIGH` 级别告警）。 |
| `2` | `MALICIOUS` | 确认存在窃密外传、Rug-Pull、持久化后门或隐写注入等恶意行为（`riskScore >= 60` 或存在 `CRITICAL` 级别告警）。 |
| `3` | `ERROR` | CLI 用法错误、无效参数、运行时失败、未完成的异常探测或收到中断信号。 |

---

## 开源协议

[MIT](./LICENSE) © 2026 kvx07
