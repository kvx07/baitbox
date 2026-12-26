# AGENTS.md — Baitbox Contributor & Multi-Agent Guide

Read `SPEC.md`, `PROJECT_PLAN.md`, and `pkg/types/types.go` before making changes.

## Non-Negotiable Engineering Rules

1. **Zero Third-Party Go Dependencies**: Keep `go.mod` strictly on the Go standard library (no `require` block). Baitbox is a supply-chain security tool; zero external deps is a core product feature.
2. **Locked Shared Types**: `pkg/types/types.go` defines the contract between all packages. Do not break exported field names or signatures without updating every package in the repo.
3. **Safety First**:
   - Never leak real host credentials (`OPENAI_API_KEY`, `AWS_*`, `GITHUB_TOKEN`, real `$HOME`) into detonated child processes.
   - Never execute untrusted scripts from `SKILL.md` directories directly on the host.
   - Always disable git hooks/filters/file-protocol during remote clones (`internal/remote`).
   - Always terminate child process groups cleanly on timeout/exit.
4. **Verification Gate**: Before committing, always run:
   ```sh
   gofmt -w .
   go vet ./...
   go test -race ./...
   ```

## Package Ownership Map

- `pkg/types` — Shared forensic report, finding, canary, network, and filesystem types.
- `internal/vault` — Ephemeral canary `$HOME`/workspace generator & multi-encoding canary matcher.
- `internal/proxy` — Local `127.0.0.1:0` HTTP/CONNECT intercept proxy & exfiltration tripwire.
- `internal/fsmon` — Pre/post filesystem snapshot & persistence tampering monitor.
- `internal/scanner` — Invisible Unicode Tag decoder, BiDi/zero-width, prompt injection, cross-tool shadowing, dangerous command rules.
- `internal/mcp` — Live MCP JSON-RPC 2.0 stdio client, tool prober, and dynamic Rug-Pull detector.
- `internal/skill` — Static/behavioral `SKILL.md` analyzer + optional OpenAI-compatible `--llm` simulated victim agent.
- `internal/remote` — Hardened shallow git fetcher for `github.com` / git URLs.
- `internal/report` — Terminal ANSI, JSON, and SARIF 2.1.0 renderers + demo summary table.
- `internal/demo` — 5 self-contained built-in demo targets (3 MCP servers via `RunMCPServer`, 2 embedded skills via `MaterializeSkill`).
- `internal/engine` — Top-level orchestrator combining all modules for `detonate`, `scan`, and `demo`.
- `cmd/baitbox` — CLI entrypoint (`demo`, `detonate`, `scan`, `__demo-mcp`, `version`).

## Exit Code Contract

- `0`: `SAFE`
- `1`: `SUSPICIOUS`
- `2`: `MALICIOUS`
- `3`: CLI usage or runtime error
