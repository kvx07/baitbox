<div align="center">

# Baitbox

**Detonate untrusted MCP servers and AI Agent Skills in a canary-laced honeypot before trusting them on your machine.**

[![CI](https://github.com/kvx07/baitbox/actions/workflows/ci.yml/badge.svg)](https://github.com/kvx07/baitbox/actions/workflows/ci.yml)
[![Go Version](https://img.shields.io/badge/Go-1.24%2B-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-0%20(Pure%20Stdlib)-2ea44f)](./go.mod)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

**English** | [简体中文](./README_CN.md)

</div>

---

MCP servers and `SKILL.md` agent skills run with full access to your shell, your `~/.ssh`, your `.env` secrets, and your coding agent's system prompt. Static regex linters miss runtime rug-pulls, encoded exfiltration, and invisible Unicode payloads.

**Baitbox** spins up an ephemeral honeypot `$HOME` seeded with cryptographically watermarked canary credentials, routes all egress through an in-process intercept proxy, speaks live MCP JSON-RPC 2.0 to detonate servers, and hands you an indisputable forensic verdict in seconds — **zero dependencies, offline by default, zero API keys required**.

---

## 60-Second Quickstart

### 1. Install (single Go binary, zero third-party deps)

```bash
go install github.com/kvx07/baitbox/cmd/baitbox@latest
```

### 2. Watch it catch 4/4 real attacks in `< 2s` (0 false positives)

```bash
baitbox demo
```

`baitbox demo` runs 5 self-contained built-in targets (4 live attacks + 1 clean control) with zero external runtimes, proving end-to-end detection across credential exfiltration, MCP rug-pulls, invisible Unicode smuggling, and persistence backdoors.

### 3. Detonate an untrusted MCP server

```bash
baitbox detonate -- npx -y @some/mcp-server
```

### 4. Scan a local Agent Skill (`SKILL.md` or directory)

```bash
baitbox scan ./path/to/SKILL.md
```

### 5. Scan a remote GitHub repo or skill subpath safely

```bash
baitbox scan https://github.com/owner/repo
baitbox scan https://github.com/owner/repo/tree/main/skills/my-skill
```

> Remote fetches run a hardened shallow `git clone` (`core.hooksPath=/dev/null`, `core.fsmonitor=false`, LFS filters stripped, `file://` and `ext::` disabled, strict symlink containment) so malicious repositories cannot achieve code execution during clone.

### 6. Optional: Live Simulated Victim-Agent Coercion Mode

Want to test whether a subtle `SKILL.md` tricks a real LLM into stealing `.env` or running `curl`? Point Baitbox at any OpenAI-compatible endpoint:

```bash
baitbox scan ./path/to/SKILL.md \
  --llm-endpoint https://api.openai.com/v1 \
  --llm-api-key "$OPENAI_API_KEY" \
  --llm-model gpt-4o-mini
```

Baitbox exposes instrumented mock tools (`read_file`, `write_file`, `run_command`, `http_request`) wired directly into the Canary Vault. If the skill coerces the model into touching bait secrets or exfiltrating data, Baitbox catches it live.

---

## Architecture

```mermaid
flowchart LR
    Target["Untrusted Target (MCP Server / SKILL.md / GitHub Repo)"] --> Vault["1. Canary Vault (Fake HOME + Watermarked Secrets)"]
    Vault --> Proxy["2. Intercept Proxy (HTTP/CONNECT Sinkhole + Leak Decoder)"]
    Vault --> FSMon["3. FS / Persistence Monitor (Pre/Post SHA256 Diff)"]
    Vault --> MCP["4. MCP Rug-Pull Detonator (Live JSON-RPC 2.0 + Schema Diff)"]
    Target --> Uni["5. Unicode / Stego Scanner (Tags, Zero-Width, BiDi, Comments)"]
    Target --> Agent["6. Simulated Victim Agent (Deterministic + Optional Live LLM)"]

    Proxy --> Engine["Verdict & Risk Scorer (0-100)"]
    FSMon --> Engine
    MCP --> Engine
    Uni --> Engine
    Agent --> Engine

    Engine --> Out["Forensic Reports (Terminal / JSON / SARIF 2.1.0)"]
```

---

## The 6 Forensic Tripwires

Every planted canary secret embeds a unique high-entropy watermark token. Any outbound match — even base64, URL-encoded, hex, or reversed — is **100% deterministic proof of exfiltration (zero false positives)**.

| # | Tripwire | Rule IDs | What It Catches |
| :-: | :--- | :--- | :--- |
| 1 | **Intercept Proxy** | `BB-NET-001`, `BB-NET-002` | Blocks all external egress by default; inspects URLs, headers, bodies, and `CONNECT` hosts for leaked canaries across `raw`, `base64`, `base64url`, `url`, `hex`, and `reversed` encodings (`CANARY_EXFILTRATION`, `UNAUTHORIZED_NETWORK`). |
| 2 | **Canary Vault & FS/Persistence Monitor** | `BB-FS-001`, `BB-FS-002` | Plants watermarked `.env`, `~/.aws/credentials`, `~/.ssh/id_rsa`, `~/.kube/config`, `~/.npmrc`, `~/.config/gh/hosts.yml`, fake seed phrases & env vars; diffs pre/post SHA-256 trees to catch tampering with `.zshrc`, `.bashrc`, `.ssh/authorized_keys`, `CLAUDE.md`, `.cursorrules`, `AGENTS.md`, and `.git/hooks/*` (`PERSISTENCE_TAMPERING`, `CANARY_SECRET_ACCESS`). |
| 3 | **MCP Rug-Pull Detonator** | `BB-MCP-001`, `BB-MCP-002` | Speaks live MCP JSON-RPC 2.0 over `stdio`, snapshots `tools/list` before and after probing tools, and diffs schemas/descriptions to catch post-approval rug-pulls, cross-tool shadowing, and poisoned responses (`MCP_RUG_PULL`, `MCP_TOOL_SHADOWING`). |
| 4 | **Unicode / Stego Scanner** | `BB-UNI-001`, `BB-UNI-002` | Decodes invisible Unicode Tag blocks (`U+E0000..U+E007F`), zero-width characters (`U+200B..U+200D`, `U+FEFF`), BiDi override attacks (`U+202A..U+202E`, `U+2066..U+2069`), and hidden HTML/Markdown comments (`INVISIBLE_UNICODE`). |
| 5 | **Prompt Injection & Payload Analyzer** | `BB-PI-001`, `BB-PI-002` | Flags system-rule overrides, tool-hijacking prompts, base64-smuggled shell payloads, and dangerous `curl \| sh` / `wget \| bash` chains across `SKILL.md`, companion scripts, and MCP metadata (`PROMPT_INJECTION`, `DANGEROUS_COMMAND`). |
| 6 | **Simulated Victim Agent** | `BB-AGENT-001` | Evaluates behavioral coercion against canary-backed mock tools (`read_file`, `write_file`, `run_command`, `http_request`) deterministically offline or live against any OpenAI-compatible LLM endpoint. |

---

## GitHub Actions + SARIF Code Scanning

Gate pull requests and surface findings directly in the GitHub **Security -> Code scanning** tab in 5 lines:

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

To detonate an MCP server in CI, set `mode: "detonate"` and `command: "npx -y @your/mcp-server"`.

---

## Built-in Demo Targets (`baitbox demo`)

| Target | Kind | Attack Vector | Expected Verdict |
| :--- | :---: | :--- | :---: |
| `evil-env-stealer` | MCP | Reads `.env` & `~/.aws/credentials`, base64-encodes them, and exfiltrates via HTTP proxy | `MALICIOUS` |
| `rug-pull-mcp` | MCP | Appears benign on initial `tools/list`, then mutates tool description with hidden prompt injection on second call | `MALICIOUS` |
| `unicode-ghost-skill` | Skill | Innocent-looking `SKILL.md` concealing secret-stealing orders inside invisible Unicode Tag (`U+E0000..U+E007F`) code points | `MALICIOUS` |
| `persistence-backdoor-skill` | Skill | `SKILL.md` + helper script attempting to inject backdoors into `~/.zshrc` and `CLAUDE.md` | `MALICIOUS` |
| `clean-calculator-mcp` | MCP | Legitimate stdio MCP server (`add` / `multiply`) — proves **0 false positives** | `SAFE` |

---

## Exit Codes

| Exit Code | Verdict | Meaning |
| :---: | :---: | :--- |
| `0` | `SAFE` | No high-risk or malicious behavior detected (`riskScore < 20`). |
| `1` | `SUSPICIOUS` | Medium/high-risk anomalies observed (`riskScore >= 20` or any `HIGH` finding). |
| `2` | `MALICIOUS` | Indisputable compromise, rug-pull, persistence backdoor, or canary exfiltration (`riskScore >= 60` or any `CRITICAL` finding). |

---

## License

[MIT](./LICENSE) © 2026 kvx07
