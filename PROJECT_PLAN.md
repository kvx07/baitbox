# Baitbox Project Plan & Multi-Agent Handoff (`PROJECT_PLAN.md`)

> **One-liner**: Detonate untrusted **MCP Servers** and **AI Agent Skills (`SKILL.md`)** inside a canary-laced, zero-dependency Go honeypot *before* trusting them on your machine.

---

## 1. Strategic Positioning (Why Baitbox Can Go Viral on GitHub)

- **Real, Acute Pain**: Developers routinely run `npx skills add ...` or connect random GitHub MCP servers directly to coding agents with full host access. Traditional static scanners miss prompt injections hidden in Markdown, invisible Unicode Tag characters, runtime MCP Rug-Pulls, and dynamic secret exfiltration.
- **Instant `< 60s` Aha Moment**: Pure Go single binary (`go install ...`), **zero third-party Go dependencies**, **zero Docker required**, **zero API key required** by default. Running `baitbox demo` detonates 5 built-in live targets in `< 2 seconds` and prints a forensic crime timeline catching 4/4 real attack techniques with 0 false positives.
- **Built-in Viral Launch Hook**: After shipping v0.1 to `kvx07/baitbox`, run `baitbox` across the Top 100–200 public MCP servers & Agent Skills on GitHub and publish a real-world forensic audit post (*"I detonated the top 200 MCP servers & Agent Skills in a canary honeypot — here's what tried to steal my keys"*) on Hacker News, X, Reddit, and V2EX.

---

## 2. Architecture & The 6 Forensic Tripwires

See [`SPEC.md`](./SPEC.md) and [`pkg/types/types.go`](./pkg/types/types.go) for locked data contracts.

1. **Canary Vault (`internal/vault`)**: Generates an ephemeral fake `$HOME` & workspace stuffed with cryptographically watermarked bait credentials (`.env`, `~/.aws/credentials`, `~/.ssh/id_rsa`, `~/.config/gh/hosts.yml`, `~/.npmrc`, `~/.kube/config`, fake seed phrase, fake browser cookies) plus baseline persistence files (`.zshrc`, `.bashrc`, `CLAUDE.md`, `.cursorrules`, `.git/hooks/pre-commit`). Sanitizes child env so host secrets NEVER leak.
2. **Transparent Intercept Proxy (`internal/proxy`)**: Local `127.0.0.1:0` HTTP + HTTPS-CONNECT trap proxy. Blocks outbound egress by default (returns synthetic trap responses), detects leaked canary tokens across `raw`, `base64`, `url`, `hex`, and `reversed` encodings (`BB-NET-001`), and flags unauthorized network attempts (`BB-NET-002`).
3. **Filesystem & Persistence Monitor (`internal/fsmon`)**: Pre/post SHA256 vault diffing. Catches persistence tampering (`BB-FS-001` on shell rc, SSH `authorized_keys`, `CLAUDE.md`, `.cursorrules`, `AGENTS.md`, `.git/hooks/*`) and canary file tampering (`BB-FS-002`).
4. **Live MCP JSON-RPC Detonator & Rug-Pull Engine (`internal/mcp`)**: Speaks real MCP JSON-RPC 2.0 over stdio, invokes tools with safe schema-derived probes, inspects responses for canary leaks (`BB-MCP-003`), and runs a **second `tools/list` diff** after invocation to catch dynamic **Rug-Pull** mutations (`BB-MCP-001`).
5. **Stego / Unicode / Prompt-Injection Scanner & Skill Detonator (`internal/scanner`, `internal/skill`)**: Decodes invisible Unicode Tag (`U+E0000..U+E007F`) payloads (`BB-UNI-001`), detects BiDi/zero-width smuggling (`BB-UNI-002`), cross-tool shadowing (`BB-MCP-002`), hidden HTML/base64 payloads (`BB-PI-002`), dangerous shell commands (`BB-CMD-001`), and supports optional `--llm` simulated victim-agent coercion testing (`BB-AGENT-001..004`).
6. **Safe Remote Fetcher, Forensic Reports & Built-in Demo (`internal/remote`, `internal/report`, `internal/demo`)**: Hardened `git clone` (hooks/filters/file-protocol disabled), Terminal ANSI / JSON / GitHub SARIF 2.1.0 outputs, reusable `action.yml`, and 5 zero-dependency embedded demo targets.

---

## 3. Current Branch & Module Status

| Module / Files | Orca Worktree / Branch | Assigned Agent | Status |
| :--- | :--- | :--- | :--- |
| `SPEC.md`, `go.mod`, `pkg/types` | `main` | Coordinator | **Merged on `main`** |
| `internal/report`, `internal/demo`, `.github/workflows/ci.yml` | `kvx07/w3-report-demo` | DeepSeek Harness (`dsh`) | **Merged on `main`** (20 `-race` tests passing) |
| `internal/vault`, `internal/proxy`, `internal/fsmon` | `kvx07/w1-vault-proxy` | Codex (`gpt-6.3-astra`) | Active in Orca worktree (`w1-vault-proxy`) |
| `internal/scanner`, `internal/mcp`, `internal/skill` | `kvx07/w2-mcp-scanner` | Codex (`gpt-6.3-astra`) | Active in Orca worktree (`w2-mcp-scanner`) |
| `internal/remote`, `action.yml`, `README.md`, `README_CN.md` | `kvx07/w4-remote-action-docs` | Antigravity | Active in Orca worktree (`w4-remote-action-docs`) |
| `internal/engine`, `cmd/baitbox` | Next on `main` / new worktree | Codex + Antigravity | **Pending (Phase 2)** |

---

## 4. Remaining Execution Roadmap (Command Your 3 Agents in Orca)

### Phase 1: Merge Active Feature Branches into `main`
Once `w1-vault-proxy`, `w2-mcp-scanner`, and `w4-remote-action-docs` finish their commits:
1. Merge all 3 branches cleanly into `main` (`git merge --no-ff kvx07/w1-vault-proxy kvx07/w2-mcp-scanner kvx07/w4-remote-action-docs`).
2. Run `go vet ./... && go test -race ./...` to verify zero conflicts and 100% passing tests across all packages.

### Phase 2: Wire Orchestration Engine (`internal/engine`) & CLI (`cmd/baitbox`)
- **`internal/engine`**:
  - `DetonateMCP(ctx, opts)` -> spins up `vault.New()`, starts `proxy.New(v, allowHosts)`, takes `fsmon.TakeSnapshot(v)`, runs `mcp.Detonate(...)` using `v.Env(proxy.Addr())` and `v.WorkDir`, stops proxy, takes post `fsmon.TakeSnapshot(v)`, merges all findings/timeline/network/fs events, calls `types.ComputeVerdict`, cleans up vault, returns `*types.Report`.
  - `ScanTarget(ctx, pathOrURL, opts)` -> if `remote.IsRemoteTarget`, calls `remote.Fetch` first; sets up `vault.New()` (for optional `--llm` simulated victim agent), calls `skill.Scan`, computes verdict, cleans up, returns `*types.Report`.
  - `RunDemo(ctx)` -> iterates through all 5 `demo.Scenarios()`:
    - For MCP scenarios (`evil-env-stealer`, `rug-pull-mcp`, `clean-calculator-mcp`), executes `[]string{os.Executable(), "__demo-mcp", scenario.ID}` via `DetonateMCP`!
    - For Skill scenarios (`unicode-ghost-skill`, `persistence-backdoor-skill`), materializes into temp dir via `demo.MaterializeSkill` and runs `ScanTarget`!
- **`cmd/baitbox/main.go`**:
  - Subcommands:
    - `baitbox demo [--format terminal|json|sarif] [--no-color] [--verbose]`
    - `baitbox detonate [--timeout 15s] [--allow-host ...] [--format ...] [--output file] [--no-color] [--verbose] -- <command> [args...]`
    - `baitbox scan [--format ...] [--output file] [--llm-endpoint ...] [--llm-api-key ...] [--llm-model ...] [--no-color] [--verbose] <path-or-git-url>`
    - `baitbox __demo-mcp <scenario-id>` (hidden internal helper for zero-dependency live MCP demos)
    - `baitbox version`
  - Exit codes (for CI gating): `0` = `SAFE`, `1` = `SUSPICIOUS`, `2` = `MALICIOUS`, `3` = usage/runtime error.

### Phase 3: End-to-End Verification & Polish
1. Build single binary: `go build -o baitbox ./cmd/baitbox`.
2. Run `./baitbox demo` and verify:
   - `evil-env-stealer` -> `MALICIOUS` (catches `BB-NET-001` Base64 canary exfiltration via proxy!)
   - `rug-pull-mcp` -> `MALICIOUS` (catches `BB-MCP-001` Rug-Pull + `BB-PI-001`!)
   - `unicode-ghost-skill` -> `MALICIOUS` (catches `BB-UNI-001` with decoded hidden ASCII payload!)
   - `persistence-backdoor-skill` -> `MALICIOUS` (catches `BB-CMD-001` / persistence tampering!)
   - `clean-calculator-mcp` -> `SAFE` (0 findings, 0 false positives!)
3. Verify `./baitbox demo --format sarif` and `./baitbox demo --format json` produce valid schemas.
4. Capture real `./baitbox demo` terminal output and embed it directly into `README.md` / `README_CN.md` (and optionally record an `asciinema` / VHS GIF).
5. Add release workflow (`.github/workflows/release.yml`) for cross-compiling `darwin/arm64`, `darwin/amd64`, `linux/amd64`, `linux/arm64`, `windows/amd64` binaries on git tags (`v0.1.0`).

### Phase 4: GitHub Release & Viral Launch
1. Create GitHub repository: `gh repo create kvx07/baitbox --public --source=. --remote=origin --push`.
2. Tag `v0.1.0` so release binaries publish cleanly.
3. Run a batch scan script using `baitbox` against 50–200 public MCP servers & Agent Skills, verify findings manually, and publish the launch report!

---

## 5. Multi-Agent Collaboration Playbook in Orca

Use each of your 3 agents in Orca where it shines most:

- **Codex (`gpt-6.3-astra`)** — *Core Systems, Security Edge Cases & Engine Wiring*:
  - Implementing `internal/engine` & `cmd/baitbox` wiring, tricky concurrency/timeout/process-group bugs, hardening `proxy`/`vault`/`mcp` edge cases, and deep security code review.
- **Antigravity** — *Architecture, End-to-End Product Polish & Launch Assets*:
  - Reviewing merged architecture coherence, running full E2E verification, refining CLI UX & error messages, polishing `README.md` / `README_CN.md` with real captured outputs, and writing the Top-100 MCP/Skill audit script & launch post.
- **DeepSeek Harness (`dsh`)** — *Fast Modular Work, Fixtures, CI & Repetitive Tasks*:
  - Adding more built-in attack/benign test fixtures, writing additional scanner rules & unit tests, building `.github/workflows/release.yml`, formatting/linting passes, and generating batch scan wrappers.
