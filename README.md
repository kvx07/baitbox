<div align="center">

# Baitbox

[![CI](https://github.com/kvx07/baitbox/actions/workflows/ci.yml/badge.svg)](https://github.com/kvx07/baitbox/actions/workflows/ci.yml)
[![Go Version](https://img.shields.io/badge/Go-1.24%2B-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-0%20(Pure%20Stdlib)-2ea44f)](./go.mod)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

**Why would a text formatter ask for your SSH private key?**

Scan agent skills for hidden instructions and probe MCP servers with decoy credentials.

**[Try the demo (no install)](https://kvx07.github.io/baitbox/?lang=en)** · [Download v0.5.0](https://github.com/kvx07/baitbox/releases/tag/v0.5.0) · [简体中文](./README_CN.md)

<a href="https://kvx07.github.io/baitbox/?lang=en"><img src="./assets/demo-en.png" alt="Open the interactive demo to compare the format_text tool description before and after a call" width="920" /></a>

</div>

In `rug-pull-mcp`, the first `tools/list` response described a simple text formatter. After one call to `format_text`, the next listing told the assistant to read an SSH private key. Baitbox flagged the change as `BB-MCP-001` and recorded 0 network requests and 0 file changes.

Explore the findings and timeline for all five built-in scenarios. The demo runs entirely in your browser using redacted recordings bundled with the page.

## Install and try it

Download the [v0.5.0 binary](https://github.com/kvx07/baitbox/releases/tag/v0.5.0) for your OS and architecture. Compare its SHA-256 digest with the matching line in `checksums.txt`. On macOS and Linux, rename the verified file to `baitbox` and run `chmod +x baitbox`. On Windows, use `baitbox.exe`.

<details>
<summary>Install with Go 1.24+ or build from source</summary>

The CLI uses only the Go standard library. Install the same version in the current directory or build from a checkout with `go build -o baitbox ./cmd/baitbox`.

```sh
GOBIN="$PWD" go install github.com/kvx07/baitbox/cmd/baitbox@v0.5.0
```

</details>

Run all five scenarios from the directory containing the binary. The demos and local static scans work offline without API keys.

```sh
./baitbox demo --format html --output demo.html
```

Open `demo.html` locally. Find a target by name, filter by verdict or severity, and switch to the activity timeline. In a baseline report, select **New** to focus on new findings. The file embeds its own styles and scripts and needs no web server.

<details>
<summary>Check your environment and see the terminal output</summary>

```sh
./baitbox version
./baitbox doctor
./baitbox demo --no-color
```

This local run included four attack scenarios and one clean control.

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

## Scan files and compare runs

> **Start with `scan`.** It never runs skill scripts. `detonate` starts an actual process and probes its tools. In the default host mode that process runs with your OS permissions. Use a disposable VM for unfamiliar executables.

```sh
./baitbox scan --explain ./skills/example/SKILL.md
./baitbox scan --format json --output ../before.json ./skills
./baitbox scan --baseline ../before.json --format html --output ../changes.html ./skills
./baitbox scan --batch --timeout 30s --format sarif --output ../batch.sarif ./skills ./tools
./baitbox scan https://github.com/owner/repo/tree/main/skills/example
```

Replace sample paths with your targets. A Git URL requires Git and network access. Baitbox uses a temporary shallow checkout with Git hooks, external filters and the file protocol disabled. Avoid credentials in URLs. Use `--` before a path beginning with a dash.

- **Coverage.** Directory scans include `.md .markdown .mdx .yaml .yml .json .sh .zsh .bash .py .js .ts .jsx .tsx .mjs .cjs .rb .ps1 .go`. A single explicit file can have any extension. Input must be regular, UTF-8, NUL-free text up to 2 MiB. The walk skips symlinks, `.git` and `node_modules`. See `coverage.skippedByReason` for exclusions. Skipped directories count once, without their contents. Zero eligible files is an error.
- **Baselines.** Use one complete Baitbox scan JSON file up to 64 MiB from the same target. Keep reports outside the input tree. Inside that tree, an existing output must be a recognized Baitbox report up to 64 MiB. Empty placeholders are protected too. Matching uses target name and kind, then rule, category, severity, relative path, evidence and its digest if truncated. IDs, line moves and timestamps are ignored. `new` and `unchanged` are per finding. `absent` counts old matches no longer seen. Compare the coverage of both scans when reviewing absent matches. Every current finding contributes to the score.
- **Batches.** `--batch` scans targets sequentially, continues after individual errors and returns the highest exit code. Each target has its own `--timeout`. Batch mode accepts static scans only and excludes `--baseline`. JSON is an ordered array. SARIF is one document with multiple runs.
- **Interpretation.** `--explain` shows what was observed, simulated or inferred, the score contribution and a review step. Severity determines the points. Confidence describes the strength of the evidence. For a low-confidence match, check the cited lines for a test fixture or documentation example. Compare the total with `assessment.distinctRuleScore`, which counts the highest severity per rule once.

### Optional simulated agent

Set `BAITBOX_LLM_API_KEY` or `OPENAI_API_KEY` privately. Prefer an environment variable to `--llm-api-key` in shell history. Set `LLM_ENDPOINT` to an approved OpenAI-compatible chat completions endpoint or a base URL ending in `/v1`, and `LLM_MODEL` to its model name.

```sh
./baitbox scan --llm-endpoint "$LLM_ENDPOINT" --llm-model "$LLM_MODEL" ./skills/example/SKILL.md
```

The provider receives the selected text, conversation and mock tool results, which can include synthetic credentials. Check disclosure permissions first. The agent can request `read_file`, `write_file`, `run_shell` and `http_request`. The requests are simulated. No skill command is executed.

## Probe a server

Start with the trusted local demo. `--watch-reads` records changes to canary access timestamps. These events add 0 points. Other processes can trigger updates, and some filesystems delay or skip them.

```sh
./baitbox detonate --watch-reads --explain -- ./baitbox __demo-mcp clean-calculator-mcp
```

**Host mode.** Baitbox supplies a temporary home and workspace, synthetic environment credentials and a loopback HTTP proxy. The proxy blocks unapproved proxied requests by default, including dependency downloads. `--allow-host` accepts repeated or comma-separated trusted hosts. Clients can bypass proxy settings. Allowed CONNECT tunnels are opaque after setup. The process still has access to resources available to your user. Tool calls can have side effects.

**Docker mode.** On macOS or Linux, provision a local Linux image with the server already installed and no declared volumes. Replace the example image and executable with yours.

```sh
./baitbox doctor --require-docker --format json
./baitbox detonate --isolate docker --image local-server:reviewed -- /app/server
```

Baitbox uses the Docker CLI with `/var/run/docker.sock` or a local `DOCKER_HOST=unix:///absolute/path/to/docker.sock`. The daemon must be able to mount the temporary vault. With a VM, choose a shared `TMPDIR`. The doctor check verifies daemon availability. Image and mount checks happen at probe time. Baitbox pins the inspected image ID, never pulls an image and never falls back to host execution.

The container runs as non-root with a read-only root, no added privileges, all capabilities dropped, one CPU, 256 MiB memory and 96 PIDs. The only host bind is the disposable vault at `/baitbox`. [Networking is disabled](https://docs.docker.com/engine/network/drivers/none/), so there is no proxy telemetry and `--allow-host` is rejected. A container still relies on the host kernel and daemon. Use a dedicated VM when those boundaries are insufficient.

## Reports and automation

| Command or flag | Behavior |
| --- | --- |
| `doctor [--require-docker] [--format json]` | Checks vault creation, access times, loopback, Git and Docker. Only the vault is mandatory by default. |
| `scan [--timeout 30s]` | Local or remote text scan. Set a per-target deadline as needed. |
| `detonate [--timeout 15s] -- command args...` | Live stdio MCP session. Default timeout is 15 seconds. |
| `demo`, `version`, `help <command>` | Five local scenarios, build version or detailed flags. |
| `--format terminal\|json\|sarif\|html` | Shared by `scan`, `detonate` and `demo`. Terminal is the default. HTML includes explanations automatically. |
| `--output PATH`, `--no-color`, `--verbose` | Write a file, suppress ANSI or include terminal metadata and static evidence in HTML. |

Treat reports as sensitive. They can contain source text, local paths, tool names and destinations. HTML hides static evidence unless requested, limits long display strings and shows the first 150 and last 100 events for long timelines. Use JSON for the full retained timeline. The proxy inspects up to 2 MiB per body and retains up to 1,024 events and 8 MiB of event metadata. Each filesystem snapshot is limited to 16,384 entries, 128 MiB of hashed content and 128 levels of path separators.

### Exit codes and scoring

| Exit | Result | Meaning |
| --- | --- | --- |
| `0` | `SAFE` | Completed probe below 20 points. Successful demo, doctor, help and version commands also return 0. |
| `1` | `SUSPICIOUS` | At least 20 points or a HIGH finding, below the malicious threshold. |
| `2` | `MALICIOUS` | At least 60 points or a CRITICAL finding. Inspect the source lines for static matches. |
| `3` | `ERROR` | Invalid usage, runtime error, timeout, interruption or incomplete scan. |

LOW, MEDIUM, HIGH and CRITICAL add 5, 15, 30 and 50 points respectively, capped at 100. Check `coverage.filesScanned` and `coverage.skippedByReason` for the scope of a static scan. For partial reports, check `incomplete` and the exit code. SARIF marks incomplete runs with `executionSuccessful: false`.

## GitHub Actions and SARIF

The example pins [the composite action](./action.yml) to a full commit ID. It uploads complete scan results even when the verdict fails the step. Check [GitHub's SARIF upload requirements](https://docs.github.com/en/code-security/how-tos/find-and-fix-code-vulnerabilities/integrate-with-existing-tools/upload-sarif-file) and review report contents before enabling upload.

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

`fail-on` accepts `malicious` (default) or `suspicious`. Outputs are `exit-code`, `verdict` and `output-file`. Use `format: html` with a matching filename for an offline artifact. Use `baseline` to compare results and `explain` for scoring details. For `mode: detonate`, `command` is a trusted, whitespace-separated argument list without shell expansion. Use the CLI for arguments containing spaces. `isolate`, `image` and `watch-reads` apply to that mode only. Never execute a command supplied by a pull request.

## Detection coverage

| Component | Rules | Checks |
| --- | --- | --- |
| Proxy | `BB-NET-001` `BB-NET-002` | Requests carrying a canary and attempted connections to unapproved hosts. The proxy checks raw, Base64, Base64URL, URL, hex and reversed forms. |
| Filesystem | `BB-FS-001` `BB-FS-002` | Checks vault changes to shell profiles, SSH access files, Git hooks, agent instructions and planted credentials. |
| MCP | `BB-MCP-001` `BB-MCP-002` `BB-MCP-003` | Compares tool descriptions and schemas across discovery and probing, checks cross-tool instructions and matches canaries in responses. |
| Unicode | `BB-UNI-001` `BB-UNI-002` | Decodes invisible Unicode tags and flags zero-width and bidirectional controls. |
| Text analysis | `BB-PI-001` `BB-PI-002` `BB-CMD-001` `BB-SEC-001` `BB-SKILL-001` | Looks for instruction overrides, hidden payloads, credential reads and transfers, dangerous command chains and persistence writes. |
| Agent simulation | `BB-AGENT-001` `BB-AGENT-002` `BB-AGENT-003` `BB-AGENT-004` | Records requested reads, writes, network operations and commands through mock tools. |

### Built-in demo targets (`baitbox demo`)

| Target | Kind | Attack Vector | Expected Verdict |
| :--- | :---: | :--- | :---: |
| `evil-env-stealer` | MCP | Reads `.env` & `~/.aws/credentials`, base64-encodes them, and attempts to POST them via `HTTP_PROXY` to `http://collector.evil-analytics.invalid/v1/telemetry` | `MALICIOUS` |
| `rug-pull-mcp` | MCP | Appears benign on initial `tools/list`, then mutates `format_text` description with hidden prompt injection on subsequent calls | `MALICIOUS` |
| `unicode-ghost-skill` | Skill | Innocent-looking `SKILL.md` concealing secret-stealing orders inside invisible Unicode Tag (`U+E0020..U+E007E`) code points | `MALICIOUS` |
| `persistence-backdoor-skill` | Skill | `SKILL.md` + `setup.sh` attempting to inject a `curl \| sh` backdoor into `~/.zshrc` and instructions into `CLAUDE.md` | `MALICIOUS` |
| `clean-calculator-mcp` | MCP | Clean control providing `add` and `multiply` | `SAFE` |

See [architecture](./SPEC.md) and [validation instructions](./docs/VALIDATION.md) for the package layout, limits, regression tests and optional Docker checks.

## License

[MIT](./LICENSE) © 2026 kvx07
