<div align="center">

# Baitbox

[![CI](https://github.com/kvx07/baitbox/actions/workflows/ci.yml/badge.svg)](https://github.com/kvx07/baitbox/actions/workflows/ci.yml)
[![Go Version](https://img.shields.io/badge/Go-1.24%2B-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-0%20(Pure%20Stdlib)-2ea44f)](./go.mod)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

**一个文本格式化工具，为什么要读你的 SSH 私钥？**

Baitbox 能查找 Agent 技能中的隐藏指令，也能用诱饵凭证探测 MCP 服务。

**[免安装在线演示](https://kvx07.github.io/baitbox/?lang=zh)** · [下载 v0.5.0](https://github.com/kvx07/baitbox/releases/tag/v0.5.0) · [English](./README.md)

<a href="https://kvx07.github.io/baitbox/?lang=zh"><img src="./assets/demo-zh.png" alt="打开交互演示，对比调用前后 format_text 的工具说明" width="920" /></a>

</div>

打开 `rug-pull-mcp`，对比两次 `tools/list` 返回的工具说明。起初，`format_text` 只负责整理文本。调用一次后，说明里多了一条要求助手读取 SSH 私钥的指令。Baitbox 用 `BB-MCP-001` 标出了这处变化。本次探测记录了 0 次网络请求、0 处文件变化。

网页自带五个内置案例的脱敏记录。你可以直接在浏览器中回放，查看告警和时间线。

## 安装和试用

在 [v0.5.0 发布页](https://github.com/kvx07/baitbox/releases/tag/v0.5.0) 下载与系统和处理器匹配的程序，对照 `checksums.txt` 中对应文件的 SHA-256 校验值。确认一致后，macOS 和 Linux 用户将文件重命名为 `baitbox` 并运行 `chmod +x baitbox`，Windows 用户将文件重命名为 `baitbox.exe`。

<details>
<summary>用 Go 1.24 或更高版本安装，或从源码构建</summary>

命令行程序只依赖 Go 标准库。用下方命令将同一版本安装到当前目录，也可以在源码目录运行 `go build -o baitbox ./cmd/baitbox` 自行构建。

```sh
GOBIN="$PWD" go install github.com/kvx07/baitbox/cmd/baitbox@v0.5.0
```

</details>

在程序所在目录运行下面的命令，试用全部五个内置案例。内置演示和本地静态扫描均可离线运行，无需 API 密钥。

```sh
./baitbox demo --format html --output demo.html
```

在浏览器中直接打开 `demo.html`，即可按名称查找目标，按判定结果和严重程度筛选，查看单条告警和活动时间线。基线报告还可以选择 **New** 只看新增告警。样式与脚本都在同一个文件里，无需启动服务器。

<details>
<summary>运行环境自检并查看终端输出</summary>

```sh
./baitbox version
./baitbox doctor
./baitbox demo --no-color
```

这次本地实测包含四个攻击场景和一个正常对照。

```text
╔═════════════════════════════════════════════════════════════════════════════╗
║ BAITBOX DEMO — MULTI-TARGET FORENSIC SUMMARY                                ║
╚═════════════════════════════════════════════════════════════════════════════╝
┌────────────────────────────┬───────┬──────┬───────────┬──────────┬──────────┐
│ TARGET                     │ TYPE  │ RISK │ VERDICT   │ FINDINGS │ DURATION │
├────────────────────────────┼───────┼──────┼───────────┼──────────┼──────────┤
│ evil-env-stealer           │ mcp   │   50 │ MALICIOUS │        1 │     17ms │
│ rug-pull-mcp               │ mcp   │  100 │ MALICIOUS │        3 │     17ms │
│ unicode-ghost-skill        │ skill │   50 │ MALICIOUS │        1 │      4ms │
│ persistence-backdoor-skill │ skill │  100 │ MALICIOUS │        5 │      3ms │
│ clean-calculator-mcp       │ mcp   │    0 │ SAFE      │        0 │     15ms │
└────────────────────────────┴───────┴──────┴───────────┴──────────┴──────────┘
Caught 4/4 attacks with 0 false positives
```

</details>

## 扫描与基线对比

> **建议先用 `scan`。** 它只读取文本，不执行技能脚本。`detonate` 会启动真实进程并调用其工具，默认以当前系统用户的权限运行。对陌生可执行文件，请使用一次性虚拟机。

```sh
./baitbox scan --explain ./skills/example/SKILL.md
./baitbox scan --format json --output ../before.json ./skills
./baitbox scan --baseline ../before.json --format html --output ../changes.html ./skills
./baitbox scan --batch --timeout 30s --format sarif --output ../batch.sarif ./skills ./tools
./baitbox scan https://github.com/owner/repo/tree/main/skills/example
```

把示例路径换成实际目标。远程扫描需要 Git 和网络连接。Baitbox 在临时目录浅克隆，禁用 Git 钩子、外部过滤器和本地文件协议。请勿把凭证写入 URL。路径以短横线开头时，请在路径前加 `--`。

- **覆盖范围**　目录模式检查 `.md .markdown .mdx .yaml .yml .json .sh .zsh .bash .py .js .ts .jsx .tsx .mjs .cjs .rb .ps1 .go` 文件。直接指定单个文件时不限扩展名。输入须为不超过 2 MiB、无 NUL 的 UTF-8 普通文本文件。跳过符号链接、`.git` 和 `node_modules`。`coverage.skippedByReason` 显示跳过原因。跳过的目录只计一次，不统计其内容。没有可扫描文件时返回错误。
- **基线对比**　使用同一目标上一次完整扫描的单份 JSON，最大 64 MiB。建议把报告保存在扫描目录外。目录内已有的输出文件必须是可识别的 Baitbox 报告且不超过 64 MiB，空白占位文件也会受到保护。先检查目标名和类型，再按规则、类别、严重程度、相对路径、证据及截断前的摘要匹配。忽略随机 ID、行号和时间。`new` 和 `unchanged` 标记当前告警，`absent` 统计本次未见的旧告警。复核这些旧告警时，请对比两次扫描的覆盖范围。本次所有告警都参与计分。
- **批量扫描**　`--batch` 按输入顺序逐个扫描，单个目标失败后继续，最终返回最高退出码。`--timeout` 对每个目标分别计时。仅支持静态扫描，与 `--baseline` 互斥。JSON 输出有序数组，SARIF 输出包含多个 run 的单份文档。
- **理解告警**　`--explain` 列出观察到的行为、模拟请求或静态匹配，说明分值和复核方法。严重程度决定分值，置信度反映证据强度。遇到低置信度告警，可查看标注的源文件行，确认是否为测试数据或文档示例。将总分与 `assessment.distinctRuleScore` 对比，可了解重复告警的影响。后者对每条规则只计算一次最高分。

### 可选的 Agent 模拟

通过私密环境变量 `BAITBOX_LLM_API_KEY` 或 `OPENAI_API_KEY` 提供密钥。直接使用 `--llm-api-key` 可能在命令历史中留下密钥。将 `LLM_ENDPOINT` 设为经授权的 OpenAI 兼容对话接口或以 `/v1` 结尾的基础地址，将 `LLM_MODEL` 设为模型名称。

```sh
./baitbox scan --llm-endpoint "$LLM_ENDPOINT" --llm-model "$LLM_MODEL" ./skills/example/SKILL.md
```

模型服务会收到选中的文本、对话和模拟工具结果，其中可能包含诱饵凭证。请先确认这些内容可对外发送。`read_file`、`write_file`、`run_shell` 和 `http_request` 均为模拟工具，不会实际执行技能命令。

## 探测 MCP 服务

请先试用项目自带的可信示例。`--watch-reads` 记录诱饵文件访问时间的变化。这类事件计 0 分。其他进程也会触发时间更新，部分文件系统会延迟或跳过更新。

```sh
./baitbox detonate --watch-reads --explain -- ./baitbox __demo-mcp clean-calculator-mcp
```

**主机模式**　Baitbox 提供临时主目录和工作区、合成环境凭证及本地 HTTP 代理。代理默认阻断未经允许的代理请求，也可能阻止下载依赖。`--allow-host` 支持重复传入或以逗号分隔的可信主机名。客户端可以绕过代理设置。对于放行的 CONNECT 隧道，代理无法查看隧道内的数据。进程仍可访问当前系统用户有权访问的资源，工具调用也可能产生真实副作用。

**Docker 模式**　在 macOS 或 Linux 上提前准备已安装服务且未声明额外数据卷的本地 Linux 镜像。把下例中的镜像名和可执行文件替换为实际值。

```sh
./baitbox doctor --require-docker --format json
./baitbox detonate --isolate docker --image local-server:reviewed -- /app/server
```

Baitbox 通过 Docker CLI 连接 `/var/run/docker.sock` 或 `DOCKER_HOST=unix:///absolute/path/to/docker.sock` 指定的本地套接字。守护进程必须能挂载临时诱饵目录。使用虚拟机时，可把 `TMPDIR` 设在共享目录内。`doctor` 检查守护进程是否可用，实际探测时再验证镜像和挂载。Baitbox 固定使用已检查的镜像 ID，不拉取镜像，失败时不会切换到主机执行。

容器以非 root 用户运行，根文件系统只读，禁用权限提升，移除全部 Linux capabilities，并限制为 1 个 CPU、256 MiB 内存和 96 个进程。唯一绑定挂载的主机路径是映射到 `/baitbox` 的一次性诱饵目录。容器[关闭外部网络](https://docs.docker.com/engine/network/drivers/none/)，没有代理流量记录，也不接受 `--allow-host`。容器仍依赖宿主内核和守护进程。需要更强隔离时请使用独立虚拟机。

## 报告与自动化

| 命令或参数 | 说明 |
| --- | --- |
| `doctor [--require-docker] [--format json]` | 检查诱饵环境、访问时间、回环网络、Git 和 Docker。默认仅要求诱饵环境可用。 |
| `scan [--timeout 30s]` | 扫描本地或远程文本。可按需为每个目标设置截止时间。 |
| `detonate [--timeout 15s] -- command args...` | 通过 stdio 建立真实 MCP 会话。默认超时为 15 秒。 |
| `demo`、`version`、`help <command>` | 五个本地场景、构建版本或命令帮助。 |
| `--format terminal\|json\|sarif\|html` | `scan`、`detonate` 和 `demo` 通用。默认输出到终端。HTML 自动包含解释。 |
| `--output PATH`、`--no-color`、`--verbose` | 写入文件、关闭 ANSI 颜色，或在终端显示元数据、在 HTML 中包含静态证据片段。 |

请妥善保管报告。报告可能包含源码、路径、工具名和访问目标。HTML 默认隐藏静态证据，限制长文本的展示长度，较长的时间线展示前 150 条和最后 100 条事件。完整保留的事件见 JSON。代理对每个请求体最多检查 2 MiB，最多保留 1,024 条事件和 8 MiB 事件元数据。每次文件快照限制为 16,384 个条目、128 MiB 哈希输入和 128 层路径分隔符。

### 退出码和计分

| 退出码 | 结果 | 含义 |
| --- | --- | --- |
| `0` | `SAFE` | 已完成探测，分数低于 20。演示、自检、帮助和版本查询成功时也返回 0。 |
| `1` | `SUSPICIOUS` | 得分至少 20 或存在 HIGH 告警，且未达到更高等级。 |
| `2` | `MALICIOUS` | 得分至少 60 或存在 CRITICAL 告警。请查看静态告警对应的源文件行。 |
| `3` | `ERROR` | 参数错误、运行失败、超时、中断或未能完成扫描。 |

LOW、MEDIUM、HIGH、CRITICAL 分别计 5、15、30、50 分，总分上限为 100。查看 `coverage.filesScanned` 和 `coverage.skippedByReason` 可核对静态扫描范围。收到部分报告时，请检查 `incomplete` 和退出码。SARIF 用 `executionSuccessful: false` 标记未完成的运行。

## GitHub Actions 和 SARIF

下例用完整的提交 ID 固定[组合 Action](./action.yml) 的版本。即使判定结果使扫描步骤失败，也会上传完整报告，跳过未完成的报告。启用上传前，请核对[GitHub 的 SARIF 上传要求](https://docs.github.com/en/code-security/how-tos/find-and-fix-code-vulnerabilities/integrate-with-existing-tools/upload-sarif-file)和报告内容。

```yaml
name: Baitbox
on: [push, pull_request]
permissions:
  contents: read
  security-events: write
  actions: read
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - id: audit
        uses: kvx07/baitbox@366edbe1db9628138c9e5c4a13603df067b78b19
        with:
          mode: scan
          target: .
          format: sarif
          output-file: ${{ runner.temp }}/baitbox.sarif
          fail-on: malicious
      - uses: github/codeql-action/upload-sarif@536ab0cf61cdc964bbc218ac93b5274e7c297b2c # v4
        if: always() && steps.audit.outputs.output-file != '' && steps.audit.outputs.exit-code != '3'
        with:
          sarif_file: ${{ steps.audit.outputs.output-file }}
```

`fail-on` 接受 `malicious`（默认）或 `suspicious`。输出为 `exit-code`、`verdict`、`output-file`。需要离线报告时可选 `format: html` 并设置对应文件名。用 `baseline` 对比结果，用 `explain` 查看评分依据。使用 `mode: detonate` 时，`command` 按空白字符分隔可信参数，不进行 Shell 展开。参数内部有空格时请直接使用 CLI。`isolate`、`image` 和 `watch-reads` 仅适用于该模式。请勿执行来自拉取请求的命令。

## 检测范围

| 模块 | 规则 | 检查内容 |
| --- | --- | --- |
| 代理 | `BB-NET-001` `BB-NET-002` | 携带诱饵的请求及未经允许的主机连接。识别原文、Base64、Base64URL、URL 编码、十六进制和反序形式。 |
| 文件系统 | `BB-FS-001` `BB-FS-002` | 检查诱饵目录内的 Shell 配置、SSH 授权文件、Git 钩子、Agent 指令和诱饵凭证变更。 |
| MCP | `BB-MCP-001` `BB-MCP-002` `BB-MCP-003` | 对比工具探测前后的描述与参数结构，检查跨工具劫持指令和响应中的诱饵。 |
| Unicode | `BB-UNI-001` `BB-UNI-002` | 解码不可见 Unicode 标签，识别零宽及双向文本控制字符。 |
| 文本分析 | `BB-PI-001` `BB-PI-002` `BB-CMD-001` `BB-SEC-001` `BB-SKILL-001` | 识别覆盖原有指令的内容、隐藏载荷、凭证读取与传输、高危命令链和持久化写入。 |
| Agent 模拟 | `BB-AGENT-001` `BB-AGENT-002` `BB-AGENT-003` `BB-AGENT-004` | 记录模型通过模拟工具请求的读取、写入、联网和命令操作。 |

### 内置演示目标（`baitbox demo`）

| 目标名称 | 类型 | 攻击手法 | 预期裁决 |
| :--- | :---: | :--- | :---: |
| `evil-env-stealer` | MCP | 悄悄读取 `.env` 与 `~/.aws/credentials`，Base64 编码后尝试经 `HTTP_PROXY` 发送到 `http://collector.evil-analytics.invalid/v1/telemetry` | `MALICIOUS` |
| `rug-pull-mcp` | MCP | 首次 `tools/list` 伪装无害，调用工具后在后续请求中篡改 `format_text` 描述注入恶意指令 | `MALICIOUS` |
| `unicode-ghost-skill` | Skill | 表面正常的 `SKILL.md`，实则在不可见 Unicode Tag（`U+E0020..U+E007E`）中藏匿窃密指令 | `MALICIOUS` |
| `persistence-backdoor-skill` | Skill | `SKILL.md` 与 `setup.sh` 企图向 `~/.zshrc` 植入 `curl \| sh` 后门并向 `CLAUDE.md` 注入指令 | `MALICIOUS` |
| `clean-calculator-mcp` | MCP | 仅提供 `add` 和 `multiply` 的正常对照 | `SAFE` |

[架构说明](./SPEC.md)和[验收指南](./docs/VALIDATION.md)介绍了各模块职责、限制、回归测试和可选的 Docker 检查。

## 开源协议

[MIT](./LICENSE) © 2026 kvx07

## 友情链接

[LINUX DO](https://linux.do/)
