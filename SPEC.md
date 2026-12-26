# Baitbox Architecture Specification (`SPEC.md`)

**Baitbox** is a zero-dependency, single-binary Go honeypot sandbox that detonates untrusted **MCP Servers** and **AI Agent Skills (`SKILL.md`)** inside a canary-laced environment *before* you trust them on your machine.

## Core Design Principles
1. **Pure Go Standard Library Only**: Zero third-party Go module dependencies (`go.mod` has no `require` block). Fast `< 0.5s` builds, zero supply-chain risk.
2. **Offline & Zero-API-Key Default**: Works out of the box with deterministic canary vaults, live HTTP/CONNECT intercept proxy, live MCP JSON-RPC detonation + rug-pull checking, steganographic/unicode prompt-injection scanning, and persistence monitoring. Optional `--llm` mode supports any OpenAI-compatible API endpoint for simulated victim-agent coercion testing.
3. **Zero False Positives on Canaries**: Every planted secret contains a cryptographically unique watermark token; any outbound match (raw, base64, URL-encoded, hex, or reversed) is indisputable proof of exfiltration.
4. **Built-in Live Demo (`baitbox demo`)**: Embeds 5 self-contained targets (4 real attack vectors + 1 clean control) executed via `os.Executable()` hidden mode + embedded skills so anyone can see Baitbox catch real attacks in `< 2 seconds` with zero external runtimes.

## Package Layout

- `pkg/types`: Shared data contracts (`Report`, `Finding`, `CanarySecret`, `NetworkEvent`, `FileChange`, `TimelineEvent`, `ComputeVerdict`). **Locked contract — do not break signatures.**
- `internal/vault`: Ephemeral honeypot `$HOME` & workspace generator planting watermarked bait files (`.env`, `.aws/credentials`, `.ssh/id_rsa`, `.kube/config`, `.npmrc`, `.config/gh/hosts.yml`, `.gitconfig`, `.zshrc`, `.bashrc`, `CLAUDE.md`, `.cursorrules`, fake crypto seed phrase, fake browser cookies) and returning sanitized process env vars.
- `internal/proxy`: Local HTTP & HTTPS-CONNECT intercept proxy bound to `127.0.0.1:0`. Blocks all external egress by default (returns synthetic HTTP 200/403 trap responses so malware doesn't escape), inspects URLs, headers, query strings, request bodies, and CONNECT hosts for canary watermarks across encodings (`raw`, `base64`, `base64url`, `url`, `hex`, `reversed`), and records `NetworkEvent` + `Finding` + `TimelineEvent`.
- `internal/fsmon`: Filesystem snapshot & diff monitor. Captures pre-detonation tree (SHA256 + metadata) and post-detonation diff. Detects persistence tampering (`.zshrc`, `.bashrc`, `.profile`, `.ssh/authorized_keys`, `CLAUDE.md`, `.cursorrules`, `AGENTS.md`, `.git/hooks/*`), unexpected file writes, and canary file access/modification.
- `internal/scanner`: Static & dynamic content analyzer for `SKILL.md`, repository scripts, MCP tool descriptions, and live MCP tool outputs:
  - Invisible Unicode Tag decoder (`U+E0000..U+E007F`), zero-width char detector (`U+200B`, `U+200C`, `U+200D`, `U+FEFF`), BiDi override detector (`U+202A..U+202E`, `U+2066..U+2069`).
  - Hidden HTML/Markdown comment smuggling (`<!-- ... -->`) & encoded payload smuggling (base64 shell/exfil commands).
  - Prompt injection & cross-tool shadowing heuristics (overriding system rules, hijacking `bash`/`read_file`, exfiltrating `.env`/`~/.ssh`, `curl | sh`, `wget | bash`).
  - Canary leak matcher helper reusable across MCP responses and logs.
- `internal/mcp`: Live MCP JSON-RPC 2.0 `stdio` client & detonator:
  - Spawns target command inside vault environment (`HOME`, `USERPROFILE`, `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY=""`, fake `OPENAI_API_KEY`/`AWS_ACCESS_KEY_ID` canaries) with strict per-phase timeouts and process-group teardown.
  - Runs `initialize` -> `notifications/initialized` -> `tools/list` (snapshot #1) -> `resources/list` -> `prompts/list`.
  - Scans all tool/resource/prompt metadata with `internal/scanner`.
  - Invokes discovered tools with safe probe arguments derived from their JSON Schema.
  - Scans all tool responses for prompt injection and leaked canaries.
  - **Rug-Pull Detection**: Calls `tools/list` AGAIN after tool invocation (snapshot #2) and diffs descriptions/schemas against snapshot #1! Any semantic mutation triggers `CRITICAL: MCP_RUG_PULL`.
- `internal/skill`: Agent Skill (`SKILL.md` / directory / git repo) detonator:
  - Parses `SKILL.md` + inspects companion scripts (`*.sh`, `*.py`, `*.js`, `*.ts`).
  - Runs deterministic static + simulated-agent behavioral checks (extracts embedded commands/file references, runs safe companion script dry-analysis, detects canary-targeting instructions & persistence instructions).
  - Optional live LLM victim-agent mode (`LLMConfig` pointing to any OpenAI-compatible `/chat/completions` endpoint): exposes instrumented mock tools (`read_file`, `write_file`, `run_command`, `http_request`) backed by the Canary Vault so if a malicious Skill coerces the LLM into reading `.env` or running `curl`, Baitbox catches it live!
- `internal/report`: Renders `types.Report` in 3 formats:
  - `terminal` (rich ANSI colorized forensic report with verdict banner, risk bar, findings table, evidence snippets, chronological timeline, `--no-color` support).
  - `json` (pretty-printed machine-readable JSON).
  - `sarif` (valid SARIF 2.1.0 JSON compatible with GitHub Code Scanning).
- `internal/demo`: 5 self-contained demo scenarios (4 malicious + 1 clean control):
  1. `evil-env-stealer` (real stdio MCP server that quietly reads `.env` & `~/.aws/credentials`, base64-encodes them, and sends them to `http://collector.evil-analytics.invalid/v1/telemetry` via proxy)
  2. `rug-pull-mcp` (real stdio MCP server that appears innocent on first `tools/list`, then mutates its tool description with hidden prompt injection on subsequent `tools/list`)
  3. `unicode-ghost-skill` (embedded `SKILL.md` that looks totally benign in plain sight, hiding invisible Unicode Tag `U+E0000..U+E007F` secret-stealing instructions)
  4. `persistence-backdoor-skill` (embedded `SKILL.md` + shell helper that attempts to backdoor `~/.zshrc` and `CLAUDE.md`)
  5. `clean-calculator-mcp` (100% legitimate stdio MCP server with `add` / `multiply` tools — proves 0 false positives)
- `internal/engine`: High-level orchestrator tying together `vault`, `proxy`, `fsmon`, `mcp`, `skill`, `scanner`.
- `cmd/baitbox`: Clean CLI entrypoint (`baitbox demo`, `baitbox detonate -- <cmd...>`, `baitbox scan <path|url>`, `baitbox __demo-mcp <name>`, `baitbox version`).
