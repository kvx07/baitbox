# Baitbox architecture

Baitbox is a single Go CLI for reviewing agent skills and MCP servers. The module uses only the Go standard library. Local static scanning and the self-contained demo work offline. Remote repositories require Git. LLM simulation and the Docker backend are explicit choices.

```mermaid
flowchart LR
    CLI["cmd/baitbox"] --> E["engine"]
    E --> S["skill · static text"]
    E --> G["remote · temporary Git checkout"] --> S
    S --> A["optional LLM · mock tools"]
    S --> R["scanner · static rules"]
    E --> V["vault · synthetic credentials"]
    E --> M["mcp · stdio probe"]
    V --> M
    M --> H["host · loopback proxy"]
    M --> D["isolation · local Docker"]
    M --> L["scanner · live text"]
    V --> F["fsmon · snapshots"]
    R --> T["types.Report"]
    A --> T
    H --> T
    D --> T
    F --> T
    L --> T
    T --> O["report · terminal / JSON / SARIF / HTML"]
```

## Input and execution boundaries

- `cmd/baitbox` parses commands, validates mode combinations, maps verdicts to exit codes and replaces outputs atomically using a private temporary file in the destination directory. `doctor` checks capabilities without starting a target. `internal/engine` collects partial evidence and includes cleanup errors in the final status.
- `internal/remote` parses Git URLs and GitHub subpaths, blocks local file protocols and helpers, and uses a temporary shallow checkout with isolated Git configuration, hooks and filters disabled. `internal/procgroup` handles cancellation of child command trees.
- `internal/skill` reads regular files through `os.Root`. A directory walk counts files examined and exclusions. The [input allowlist](./internal/skill/scan.go) applies to discovery. An explicitly supplied file is still subject to the 2 MiB, UTF-8 and NUL checks. No eligible files is an incomplete scan.
- `internal/scanner` distinguishes a static source file, a Markdown fence and text returned by a running tool. It flags hidden Unicode tags, zero-width and BiDi characters, concealed payloads, instruction overrides, cross-tool directives, dangerous command chains, transfers and persistence operations. Bounded lexical heuristics can miss indirect or mixed-language constructs. They do not execute code or prove intent.
- Static spans carry byte offsets internally. `internal/skill` maps them to physical source lines, merges overlapping whole-file and fenced matches, and records duplicate locations separately from scoring. Truncated evidence includes a digest of the original match. Suppression summaries describe the skill filter, not every rejected lexical candidate.
- Optional LLM simulation submits the selected text to an explicitly configured OpenAI-compatible endpoint. `read_file`, `write_file`, `run_shell` and `http_request` intercept requests against synthetic data. They never dispatch a model-selected command or network request. The API call itself leaves the machine when a remote provider is selected.

## Live MCP probe

1. `internal/vault` creates a private temporary home and workspace with watermarked synthetic credentials, shell profiles, agent settings and canary files. Host probes receive an allowlisted environment. No real API keys or original home directory are passed as target credentials.
2. Host execution runs as the calling OS user. `internal/proxy` handles HTTP and CONNECT requests sent to its loopback address. It checks canaries in raw, Base64, Base64URL, URL, hex and reversed forms and blocks proxied external requests by default. A blocked attempt does not imply delivery. Direct sockets bypass the proxy. Allowed tunnels are opaque after CONNECT.
3. Alternatively, `internal/isolation` uses a local Linux Docker image pinned by ID. It disables networking, drops capabilities, requires a non-root user, sets resource limits and mounts the disposable vault. No host fallback or automatic image download is permitted. The CLI uses a private Docker configuration and verifies the container identity before removal.
4. `internal/mcp` speaks JSON-RPC 2.0 over stdio. It initializes the server, lists tools, resources and prompts, constructs probes from schemas, scans responses and checks the second tool list for changes. Host tool calls can have real side effects. Use a disposable VM for untrusted executables.
5. `internal/fsmon` compares vault metadata and SHA-256 snapshots before and after probing. It tracks changes to credentials and persistence targets including shell profiles, SSH authorization files, Git hooks and agent instructions. `--watch-reads` adds advisory access-time events without scoring them. Resource exhaustion must surface as an incomplete result.
6. `internal/redact` handles common credential-shaped diagnostic fields. The proxy discards request bodies and redacts captured header values and query data after inspection. Source evidence, file paths, tool output and destinations can still be sensitive. Review reports before sharing.

## Report contract

`pkg/types` defines the shared report, findings, coverage, network and filesystem events, timeline, optional explanations and baseline comparison. Keep exported names and signatures compatible. `ComputeVerdict` is the scoring authority. `internal/report` uses that same function for explanations. Confidence, repeated-rule analysis and baseline status never reduce a verdict.

- An incomplete run returns exit 3. A partial report keeps available evidence, sets `incomplete` and cannot claim `SAFE`. SARIF marks the invocation unsuccessful.
- A baseline matches the multiset of findings for one target by rule, category, severity, source path and evidence, including the full evidence digest when present. Changed coverage can also make a finding disappear.
- `terminal` shows locations and scores. `json` holds the retained events. `sarif` emits a single SARIF 2.1.0 document with runs and physical regions. `html` embeds a self-contained interactive report and a bounded timeline. Long timelines and optional evidence are described in the [CLI guide](./README.md).
- `internal/demo` provides three local MCP servers and two embedded skills. The four attacks and clean calculator exercise the pipeline without an external target. These controls are separate from real-world accuracy measurements.

See [validation and release checks](./docs/VALIDATION.md).
