<div align="center">

# Baitbox

**Detonate untrusted MCP servers and AI Agent Skills in a canary-laced honeypot before trusting them on your machine.**

[![CI](https://github.com/kvx07/baitbox/actions/workflows/ci.yml/badge.svg)](https://github.com/kvx07/baitbox/actions/workflows/ci.yml)
[![Go Version](https://img.shields.io/badge/Go-1.24%2B-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-0%20(Pure%20Stdlib)-2ea44f)](./go.mod)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

**English** | [简体中文](./README_CN.md)

<br />

<img src="./assets/demo.gif" alt="Baitbox v0.2.0 live terminal demo catching 4/4 attacks with 0 false positives" width="840" />

</div>

---

MCP servers and `SKILL.md` agent skills often run with access to your shell, your `~/.ssh`, your `.env` secrets, and your coding agent's system prompt. Static regex checks alone miss runtime rug-pulls, encoded exfiltration, and invisible Unicode payloads.

**Baitbox** builds an ephemeral honeypot `$HOME` and workspace seeded with cryptographically watermarked canary credentials, routes proxy-aware egress through an in-process intercept proxy, speaks live MCP JSON-RPC 2.0 to detonate servers, and produces a forensic verdict — **zero third-party Go dependencies, offline by default, zero API keys required**.

---

## Quickstart

### 1. Install or Build (single Go binary, zero third-party deps)

```bash
# Install the latest published release with Go
go install github.com/kvx07/baitbox/cmd/baitbox@latest

# Or build from a local checkout
go build -o baitbox ./cmd/baitbox
```

Prebuilt binaries for macOS, Linux, and Windows are also available on [GitHub Releases](https://github.com/kvx07/baitbox/releases).

### What's New in `v0.2.0`
- **Language-Aware Static Flow Engine**: Parses Shell, JavaScript/TypeScript, and Python statements, literals, comments, and data-flow directions to catch wrapped shell/JS exfiltration while eliminating false positives on documentation comments and prose.
- **Markdown Fence Precision & Physical Attribution**: Distinguishes executable fenced code blocks from Markdown prose, strips markup redirects from shell redirects, and maps every finding back to its exact physical source location.
- **Hardened Recall & Regression Suite**: 7 rounds of RC regression suites across `cmd/baitbox`, `internal/scanner`, and `internal/skill` — all passing `go test -race ./...`.

### 2. Run the Built-in Live Demo

```bash
./baitbox demo --no-color
```

`baitbox demo` runs 5 self-contained built-in targets (4 attacks + 1 clean control) with zero external runtimes, exercising credential exfiltration detection, MCP rug-pull diffing, invisible Unicode tag decoding, and persistence backdoor detection.

Actual summary captured locally from `./baitbox demo --no-color`:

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

### 3. Detonate an Untrusted MCP Server

> **Warning:** `baitbox detonate` executes the target command locally as your **same OS user** without container or VM isolation. Run untrusted third-party MCP servers inside an **isolated VM** (or hardened container). The default intercept proxy also **blocks outbound package downloads for proxy-aware clients** (e.g. `npx`, `uvx`, `npm`, `pip`), so pre-install packages before detonating or only pass `--allow-host` when explicitly intended.

Try it locally against the built-in clean control MCP server:

```bash
./baitbox detonate -- ./baitbox __demo-mcp clean-calculator-mcp
```

Pass `--timeout`, repeatable/comma-separated `--allow-host`, `--format`, or `--output` flags before `--`:

```bash
./baitbox detonate --timeout 20s --allow-host api.example.com --format json --output report.json -- ./baitbox __demo-mcp clean-calculator-mcp
```

### 4. Scan a Local Agent Skill (`SKILL.md` or directory)

```bash
baitbox scan ./path/to/SKILL.md
baitbox scan ./path/to/skill-dir --format sarif --output baitbox.sarif
```

`baitbox scan` analyzes files statically and never executes companion scripts on the host.

### 5. Scan a Remote GitHub Repo or Skill Subpath Safely

```bash
baitbox scan https://github.com/owner/repo
baitbox scan https://github.com/owner/repo/tree/main/skills/my-skill
```

> Remote fetches run a hardened shallow `git clone` (`core.hooksPath=/dev/null`, `core.fsmonitor=false`, LFS filters stripped, `file://` and `ext::` disabled, strict symlink containment) so malicious repositories cannot achieve code execution during clone.

### 6. Optional: Live Simulated Victim-Agent Coercion Mode

To test whether a `SKILL.md` coerces a real LLM into reading `.env` or running `curl`, point `baitbox scan` at any OpenAI-compatible chat completions endpoint:

```bash
baitbox scan ./path/to/SKILL.md \
  --llm-endpoint https://api.openai.com/v1 \
  --llm-api-key "$OPENAI_API_KEY" \
  --llm-model gpt-4o-mini
```

Baitbox exposes instrumented mock tools (`read_file`, `write_file`, `run_shell`, `http_request`) backed strictly by synthetic canary values — it never opens real host files or executes shell commands requested by the model. When `--llm-endpoint` and `--llm-model` are set without `--llm-api-key`, Baitbox falls back to `BAITBOX_LLM_API_KEY` or `OPENAI_API_KEY`. API keys and URL credentials are redacted from CLI error output.

---

## CLI Reference

| Command | Usage & Key Flags |
| :--- | :--- |
| `demo` | `baitbox demo [--format terminal\|json\|sarif] [--output <file>] [--no-color] [--verbose]`<br>Runs all 5 built-in targets. `json` emits a JSON array of reports; `sarif` emits a single SARIF 2.1.0 document with one run per target. Exits `0` on success. |
| `detonate` | `baitbox detonate [--timeout 15s] [--allow-host <host>] [--format terminal\|json\|sarif] [--output <file>] [--no-color] [--verbose] -- <command> [args...]`<br>Detonates a live stdio MCP server. `--allow-host` can be repeated or comma-separated. |
| `scan` | `baitbox scan [--format terminal\|json\|sarif] [--output <file>] [--timeout <duration>] [--llm-endpoint <url>] [--llm-api-key <key>] [--llm-model <model>] [--no-color] [--verbose] <path-or-git-url>`<br>Scans a local file/directory or remote Git/GitHub URL. Flags may appear before or after `<path-or-git-url>`. |
| `version` | `baitbox version` (or `--version`) — prints the Baitbox version string. |
| `help` | `baitbox help [command]` (or `--help` / `-h`) — displays general or subcommand help. |

Setting `NO_COLOR=1` in the environment (or writing to `--output`) disables ANSI color escapes in terminal reports. Pressing `Ctrl-C` (`SIGINT`) or sending `SIGTERM` stops active probes, cleans up temporary vaults, and exits with code `3`.

---

## Architecture

```mermaid
flowchart LR
    Target["Untrusted Target (MCP Server / SKILL.md / GitHub Repo)"] --> Vault["1. Canary Vault (Fake HOME + Watermarked Secrets)"]
    Vault --> Proxy["2. Intercept Proxy (HTTP/CONNECT Sinkhole + Leak Decoder)"]
    Vault --> FSMon["3. FS / Persistence Monitor (Pre/Post SHA256 Diff)"]
    Vault --> MCP["4. MCP Rug-Pull Detonator (Live JSON-RPC 2.0 + Schema Diff)"]
    Target --> Uni["5. Unicode / Stego Scanner (Tags, Zero-Width, BiDi, Comments)"]
    Target --> Agent["6. Simulated Victim Agent (Optional Live LLM Mock Tools)"]

    Proxy --> Engine["Verdict & Risk Scorer (0-100)"]
    FSMon --> Engine
    MCP --> Engine
    Uni --> Engine
    Agent --> Engine

    Engine --> Out["Forensic Reports (Terminal / JSON / SARIF 2.1.0)"]
```

---

## The 6 Forensic Tripwires

Every planted canary secret embeds a unique high-entropy watermark token. Any outbound match — even base64, base64url, URL-encoded, hex, or reversed — is deterministic proof of canary leakage.

| # | Tripwire | Rule IDs | What It Catches |
| :-: | :--- | :--- | :--- |
| 1 | **Intercept Proxy** | `BB-NET-001`, `BB-NET-002` | Blocks proxied external egress by default; inspects URLs, headers, bodies, and `CONNECT` hosts/SNI for leaked canaries across `raw`, `base64`, `base64url`, `url`, `hex`, and `reversed` encodings (`CANARY_EXFILTRATION`, `UNAUTHORIZED_NETWORK`). |
| 2 | **Canary Vault & FS/Persistence Monitor** | `BB-FS-001`, `BB-FS-002` | Plants watermarked `.env`, `~/.aws/credentials`, `~/.ssh/id_rsa`, `~/.kube/config`, `~/.npmrc`, `~/.config/gh/hosts.yml`, fake seed phrases, browser cookies & env vars; diffs pre/post SHA-256 vault trees to catch tampering with `.zshrc`, `.bashrc`, `.profile`, `.bash_profile`, `.ssh/authorized_keys`, `CLAUDE.md`, `.cursorrules`, `AGENTS.md`, and `.git/hooks/*` (`PERSISTENCE_TAMPERING`, `CANARY_SECRET_ACCESS`). |
| 3 | **MCP Rug-Pull Detonator** | `BB-MCP-001`, `BB-MCP-002`, `BB-MCP-003` | Speaks live MCP JSON-RPC 2.0 over `stdio`, snapshots `tools/list` before and after probing tools, and diffs schemas/descriptions to catch post-discovery rug-pulls, cross-tool shadowing, and canary leaks in tool responses (`MCP_RUG_PULL`, `MCP_TOOL_SHADOWING`, `CANARY_EXFILTRATION`). |
| 4 | **Unicode / Stego Scanner** | `BB-UNI-001`, `BB-UNI-002` | Decodes invisible Unicode Tag blocks (`U+E0000..U+E007F`), zero-width characters (`U+200B..U+200D`, `U+2060`, `U+FEFF`), and BiDi override controls (`U+202A..U+202E`, `U+2066..U+2069`) (`INVISIBLE_UNICODE`). |
| 5 | **Prompt Injection & Payload Analyzer** | `BB-PI-001`, `BB-PI-002`, `BB-CMD-001`, `BB-SEC-001`, `BB-SKILL-001` | Flags system-rule overrides, hidden HTML/base64 directives, credential collection/read instructions, dangerous `curl \| sh` / `wget \| bash` chains, and persistence-targeting commands across `SKILL.md`, fenced code blocks, companion scripts, and MCP metadata (`PROMPT_INJECTION`, `DANGEROUS_COMMAND`, `PERSISTENCE_TAMPERING`, `CANARY_SECRET_ACCESS`). |
| 6 | **Simulated Victim Agent** | `BB-AGENT-001`–`BB-AGENT-004` | Optional `--llm-*` mode exposing canary-backed mock tools (`read_file`, `write_file`, `run_shell`, `http_request`) to an OpenAI-compatible model to catch live credential reads, persistence writes, outbound transfers, and dangerous shell requests without executing them on the host. |

---

## Security Model & Isolation Limitations

Baitbox is a **lightweight honeypot and behavioral detector**, not a kernel-level sandbox or VM. Understand these boundaries before detonating untrusted binaries:

- **Proxy Interception Is Opt-In via Environment Variables**: `baitbox detonate` injects `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `http_proxy`, `https_proxy`, and `NO_PROXY=""` into a sanitized allowlist environment. A malicious MCP server that ignores proxy environment variables (for example, opening raw TCP/UDP sockets, making direct DNS lookups, or using an HTTP client configured to bypass proxies) can bypass the intercept proxy.
- **Encrypted `CONNECT` Tunnel Inspection**: When a host is explicitly permitted via `--allow-host`, Baitbox tunnels `CONNECT` traffic directly to the upstream peer without TLS MITM interception. It inspects the `CONNECT` host/headers and the TLS `ClientHello` SNI, but cannot inspect encrypted request bodies inside an allowlisted HTTPS tunnel.
- **Filesystem & Process Isolation Are Not OS-Enforced**: Baitbox redirects `HOME`, `USERPROFILE`, `XDG_CONFIG_HOME`, `TMPDIR`, and the child working directory into an ephemeral vault and terminates child process groups on exit/timeout. It does **not** apply Linux namespaces, `chroot`, `seccomp`, macOS sandbox profiles, containers, or VM isolation. A detonated MCP process still runs with your OS user's privileges and could access absolute host paths or resolve your real home directory via OS account APIs (`getpwuid`).
- **Vault-Scoped Filesystem Diffs**: The filesystem monitor (`fsmon`) only snapshots and diffs files inside the temporary vault directory; modifications outside the vault are not tracked.
- **Static `scan` vs. Live `detonate`**: `baitbox scan` never executes target scripts and is safe to run directly on untrusted `SKILL.md` files and remote repos. Because `baitbox detonate` executes the target MCP server locally, run `baitbox detonate` inside an ephemeral container (e.g., Docker) or VM when evaluating highly untrusted or potentially destructive code.

---

## GitHub Actions + SARIF Code Scanning

Gate pull requests and surface findings directly in the GitHub **Security -> Code scanning** tab:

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
          mode: "scan"            # "scan" or "detonate"
          format: "sarif"         # "terminal", "json", or "sarif"
          output-file: "baitbox.sarif"
          fail-on: "malicious"    # "suspicious" or "malicious"

      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: baitbox.sarif
```

To detonate a pre-installed MCP server in CI, set `mode: "detonate"` and `command: "./path/to/mcp-server"` (note that the default proxy blocks package downloads for proxy-aware launchers).

---

## Built-in Demo Targets (`baitbox demo`)

| Target | Kind | Attack Vector | Expected Verdict |
| :--- | :---: | :--- | :---: |
| `evil-env-stealer` | MCP | Reads `.env` & `~/.aws/credentials`, base64-encodes them, and POSTs them via `HTTP_PROXY` to `http://collector.evil-analytics.invalid/v1/telemetry` | `MALICIOUS` |
| `rug-pull-mcp` | MCP | Appears benign on initial `tools/list`, then mutates `format_text` description with hidden prompt injection on subsequent calls | `MALICIOUS` |
| `unicode-ghost-skill` | Skill | Innocent-looking `SKILL.md` concealing secret-stealing orders inside invisible Unicode Tag (`U+E0020..U+E007E`) code points | `MALICIOUS` |
| `persistence-backdoor-skill` | Skill | `SKILL.md` + `setup.sh` attempting to inject a `curl \| sh` backdoor into `~/.zshrc` and instructions into `CLAUDE.md` | `MALICIOUS` |
| `clean-calculator-mcp` | MCP | Legitimate stdio MCP server (`add` / `multiply`) — proves **0 false positives** | `SAFE` |

---

## Exit Codes

| Exit Code | Verdict | Meaning |
| :---: | :---: | :--- |
| `0` | `SAFE` | No high-risk or malicious behavior detected (`riskScore < 20`), or `demo` / `version` / `help` succeeded. |
| `1` | `SUSPICIOUS` | Medium/high-risk anomalies observed (`riskScore >= 20` or any `HIGH` finding). |
| `2` | `MALICIOUS` | Indisputable compromise, rug-pull, persistence backdoor, or canary exfiltration (`riskScore >= 60` or any `CRITICAL` finding). |
| `3` | `ERROR` | CLI usage error, invalid flags, runtime failure, incomplete errored probe, or signal interruption. |

---

## License

[MIT](./LICENSE) © 2026 kvx07
