# Validating a Baitbox build

Run from a trusted checkout with Go 1.24 or newer. No external corpus, registry, model or live server is needed for the default tests. The tests create their own temporary files, local services and inert text fixtures.

## Required local checks

```sh
gofmt -w .
git diff --check
test "$(go list -m all)" = github.com/kvx07/baitbox
go vet ./...
go test -race -count=1 ./...
```

In CI use `test -z "$(gofmt -l .)"` to check formatting without rewriting files. The race detector requires a supported platform and C toolchain. For a focused run, select the CLI regressions and the labeled text pairs.

```sh
go test -count=1 -run '^TestRC' ./cmd/baitbox
go test -count=1 -run '^TestPrecisionPairs$' ./internal/skill
```

The [paired corpus](../internal/skill/testdata/precision.json) contains authored text expected to produce either a specific rule on a physical line or no findings. Cover both directions when changing a rule. Keep the clean case close to the signal. Never execute the fixture as a script. Use a distinct holdout for review when developing new rules.

## Fuzz and measure

```sh
go test -run '^$' -fuzz '^FuzzStaticOffsets$' -fuzztime=30s -parallel=2 ./internal/scanner
go test -run '^$' -fuzz '^FuzzStaticSourceLines$' -fuzztime=30s -parallel=2 ./internal/skill
go test -run '^$' -bench '^BenchmarkStaticSkill$' -benchmem -count=5 ./internal/skill
```

Compare the same workloads on the same machine and Go toolchain. Alternate revisions, report medians and allocations and keep results for fences and late matches alongside dense prose. The fuzzers check invariants such as valid spans and source lines. They do not measure detection accuracy.

## Exercise the CLI

```sh
work=$(mktemp -d)
go build -trimpath -o "$work/baitbox" ./cmd/baitbox
"$work/baitbox" doctor
"$work/baitbox" demo --format html --output "$work/demo.html"
"$work/baitbox" demo --format sarif --output "$work/demo.sarif"
"$work/baitbox" demo --format json --explain --output "$work/demo.json"
mkdir "$work/sample"
printf '%s\n' 'Calculate the sum of two numbers.' > "$work/sample/SKILL.md"
"$work/baitbox" scan --format json --output "$work/before.json" "$work/sample"
"$work/baitbox" scan --baseline "$work/before.json" --explain "$work/sample"
"$work/baitbox" detonate -- "$work/baitbox" __demo-mcp clean-calculator-mcp
```

Expect four malicious demo verdicts, one clean control and a zero exit for a successful demo. The unchanged example and calculator should each exit 0. Open the HTML file offline, check filtering and inspect event details. For SARIF validate the complete document and URI formats against [OASIS 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json) and [Errata 01](https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json). Schema validation alone cannot establish successful ingestion by a hosting provider.

## Optional local Docker integration

Use a dedicated local Linux daemon on macOS or Linux. Make sure the test process and daemon see the same absolute temporary directory. When using a VM set `TMPDIR` to a writable, shared path. Select a local socket explicitly through `DOCKER_HOST` if the daemon is outside `/var/run/docker.sock`.

```sh
"$work/baitbox" doctor --require-docker
go vet -tags=integration ./...
go test -race -count=1 -tags=integration -run '^TestDockerIsolation$' ./cmd/baitbox
```

The test compiles the CLI and the [probe fixture](../internal/isolation/testdata/probe.go) into a temporary Linux image using `docker image import`. It needs no base image. It checks identity, mount and network restrictions, environment separation, ordinary operation, filesystem changes, failed protocol and timeout cleanup. It removes the test image. Use only the test's own containers and image when investigating a failed run.

## Before promotion

1. Build from the intended clean commit. Record `git rev-parse HEAD` and verify `go version -m` on each binary. Check the embedded version, platform, revision, `vcs.modified=false` and checksums. Cross-compilation alone does not test target execution.
2. Compare static results on the same pinned text set and record scanner coverage separately. For changes in discovery, run a second comparison that includes newly eligible files. Keep sample content out of published artifacts.
3. Review newly missing signals, evidence locations, duplicate counts and changed verdicts individually. Report annotation counts separately from raw alert counts. A reduction in alerts is insufficient to estimate a false-positive rate.
4. Verify the intended GitHub workflow, permissions and artifact set before requesting a tag. Local tests do not publish a release.
