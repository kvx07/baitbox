// Package engine runs Baitbox probes and assembles their forensic reports.
package engine

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/kvx07/baitbox/internal/fsmon"
	"github.com/kvx07/baitbox/internal/mcp"
	"github.com/kvx07/baitbox/internal/proxy"
	"github.com/kvx07/baitbox/internal/remote"
	"github.com/kvx07/baitbox/internal/skill"
	"github.com/kvx07/baitbox/internal/vault"
	"github.com/kvx07/baitbox/pkg/types"
)

// Version may be overridden at build time with -ldflags -X.
var Version = "0.2.1"

// Options configures an MCP command and its proxy allowlist, or a skill
// scan and its optional simulated agent. Zero Timeout uses the MCP default
// for detonation and the caller's deadline for scans.
type Options struct {
	WatchReads  bool
	Command     []string
	Timeout     time.Duration
	AllowHosts  []string
	LLM         *skill.LLMConfig
	ReportPaths []string
}

func count(n int, noun string) string {
	if n != 1 {
		noun += "s"
	}
	return fmt.Sprintf("%d %s", n, noun)
}

func newReport(start time.Time, kind types.TargetKind, name string, v *vault.Vault) *types.Report {
	return &types.Report{
		TargetKind: kind, TargetName: name, StartedAt: start, BaitboxVer: Version,
		CanariesCount: len(v.Canaries), Findings: []types.Finding{},
		Timeline: []types.TimelineEvent{{
			Timestamp: time.Now(), Source: "vault", Action: "PLANT_CANARY",
			Detail: fmt.Sprintf("Planted %d canary credentials", len(v.Canaries)),
		}},
	}
}

func finish(r *types.Report, err error) {
	slices.SortStableFunc(r.Timeline, func(a, b types.TimelineEvent) int {
		return a.Timestamp.Compare(b.Timestamp)
	})
	r.RiskScore, r.Verdict = types.ComputeVerdict(r.Findings)
	if err != nil {
		r.Incomplete = true
		r.Summary = "Incomplete. " + r.Summary
		// A failed probe cannot establish that a target is safe.
		if r.Verdict == types.VerdictSafe {
			r.Verdict = ""
		}
	}
	r.CompletedAt = time.Now()
	r.DurationMs = r.CompletedAt.Sub(r.StartedAt).Milliseconds()
}

func cleanup(err *error, what string, remove func() error) {
	if e := remove(); e != nil {
		*err = errors.Join(*err, fmt.Errorf("clean up %s: %w", what, e))
	}
}

// DetonateMCP runs a stdio server in a disposable vault. If the server fails
// after starting, the returned error may accompany a partial forensic report.
func DetonateMCP(ctx context.Context, opts Options) (r *types.Report, err error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(opts.Command) == 0 || strings.TrimSpace(opts.Command[0]) == "" {
		return nil, errors.New("missing MCP command")
	}
	start := time.Now()
	// Include cleanup errors in the final status as well as probe errors.
	defer func() {
		if r != nil {
			finish(r, err)
		}
	}()
	// Resolve explicit relative executables before switching to the vault.
	// Leave bare commands to exec.LookPath and never interpret arguments.
	command := slices.Clone(opts.Command)
	if filepath.Base(command[0]) != command[0] && !filepath.IsAbs(command[0]) {
		command[0], err = filepath.Abs(command[0])
		if err != nil {
			return nil, fmt.Errorf("resolve MCP executable: %w", err)
		}
	}
	v, err := vault.New()
	if err != nil {
		return nil, fmt.Errorf("create MCP vault: %w", err)
	}
	defer cleanup(&err, "MCP vault", v.Cleanup)
	r = newReport(start, types.TargetKindMCP, filepath.Base(command[0]), v)
	r.TargetCommand = strings.Join(opts.Command, " ")
	r.Isolation = "host"
	if opts.WatchReads {
		r.ReadMonitor = "canary_atime"
	}

	p, err := proxy.New(v, opts.AllowHosts)
	if err != nil {
		return nil, fmt.Errorf("create proxy: %w", err)
	}
	probe := mcp.DefaultDetonateOptions()
	probe.Command, probe.WorkDir, probe.Env = command, v.WorkDir, v.Env(p.Addr())
	probe.Canaries = v.Canaries
	if opts.Timeout > 0 {
		probe.Timeout = opts.Timeout
	}
	before, result, err := runProbe(ctx, v, p, probe, opts.WatchReads)
	if result == nil {
		return nil, err
	}
	r.Findings = append(r.Findings, result.Findings...)
	r.Timeline = append(r.Timeline, result.Timeline...)
	r.NetworkEvents = p.Events()
	r.Findings = append(r.Findings, p.Findings()...)
	r.Timeline = append(r.Timeline, p.Timeline()...)

	// Collect evidence even when the server timed out or broke the protocol.
	after, snapshotErr := snapshotAfterProbe(v)
	if snapshotErr != nil {
		err = errors.Join(err, fmt.Errorf("snapshot after MCP: %w", snapshotErr))
	} else {
		changes, findings, events := fsmon.Diff(v, before, after)
		if opts.WatchReads {
			hints, accesses := fsmon.AccessHints(v, before, after)
			changes = append(changes, hints...)
			events = append(events, accesses...)
		}
		r.FileChanges = changes
		r.Findings = append(r.Findings, findings...)
		r.Timeline = append(r.Timeline, events...)
	}
	r.Summary = fmt.Sprintf("Discovered %s and made %s. Recorded %s and %s.",
		count(len(result.ToolsDiscovered), "tool"), count(result.ToolsInvoked, "tool call"),
		count(len(r.NetworkEvents), "network request"), count(len(r.FileChanges), "file change"))
	if opts.WatchReads {
		r.Summary += " Access time changes are possible reads and do not affect scoring."
	}
	return r, err
}

func snapshotAfterProbe(v *vault.Vault) (*fsmon.Snapshot, error) {
	// OpenRoot follows the final component. Refuse a vault root replaced
	// with a symlink by the child before walking the tree.
	info, err := os.Lstat(v.RootDir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, errors.New("vault root is no longer a directory")
	}
	return fsmon.TakeSnapshot(v)
}

func runProbe(ctx context.Context, v *vault.Vault, p *proxy.InterceptProxy, opts mcp.DetonateOptions, watchReads bool) (
	before *fsmon.Snapshot, result *mcp.DetonateResult, err error,
) {
	// New already holds a listener. Always stop it, even on setup failure.
	// Give shutdown its own deadline since the caller may have canceled.
	defer func() {
		shutdown, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if e := p.Stop(shutdown); e != nil {
			err = errors.Join(err, fmt.Errorf("stop proxy: %w", e))
		}
	}()
	if err := p.Start(); err != nil {
		return nil, nil, fmt.Errorf("start proxy: %w", err)
	}
	before, err = fsmon.TakeSnapshot(v)
	if err != nil {
		return nil, nil, fmt.Errorf("snapshot before MCP: %w", err)
	}
	if watchReads {
		if err := fsmon.ArmAccessHints(v, before); err != nil {
			return nil, nil, fmt.Errorf("enable read hints: %w", err)
		}
	}
	// Detonate owns process-group cancellation and reaps the child before
	// returning, so no ordinary descendants race the post-probe snapshot.
	result, err = mcp.Detonate(ctx, opts)
	if err != nil {
		err = fmt.Errorf("detonate MCP: %w", err)
	}
	return before, result, err
}

// ScanTarget inspects local skills and repositories or fetches a remote target
// first. The optional simulated agent receives only synthetic credentials.
func ScanTarget(ctx context.Context, target string, opts Options) (r *types.Report, err error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(target) == "" {
		return nil, errors.New("missing scan target")
	}
	start := time.Now()
	// Include cleanup errors in the final status as well as probe errors.
	defer func() {
		if r != nil {
			finish(r, err)
		}
	}()
	if opts.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, opts.Timeout)
		defer cancel()
	}
	path, kind := target, types.TargetKindSkill
	if remote.IsRemoteTarget(target) {
		fetched, fetchErr := remote.Fetch(ctx, target)
		if fetchErr != nil {
			if ctx.Err() != nil {
				fetchErr = ctx.Err()
			}
			return nil, fmt.Errorf("fetch repository: %w", fetchErr)
		}
		defer cleanup(&err, "repository", fetched.Cleanup)
		path, kind = fetched.ScanPath, types.TargetKindRepo
	}
	v, err := vault.New()
	if err != nil {
		return nil, fmt.Errorf("create scan vault: %w", err)
	}
	defer cleanup(&err, "scan vault", v.Cleanup)
	r = newReport(start, kind, filepath.Base(path), v)
	if kind == types.TargetKindRepo {
		// Keep the remote identity without exposing credentials or the
		// random checkout directory in the report.
		r.TargetName = strings.TrimSpace(target)
		if u, e := url.Parse(r.TargetName); e == nil {
			u.User, u.RawQuery, u.Fragment, u.ForceQuery = nil, "", "", false
			r.TargetName = u.String()
		}
	}

	// Vault file paths are relative to RootDir. The simulated reader resolves
	// requested paths against HomeDir or WorkDir, so supply absolute matches.
	canaries := slices.Clone(v.Canaries)
	for i, c := range canaries {
		canaries[i].FilePath = filepath.Join(v.RootDir, c.FilePath)
	}
	result, err := skill.Scan(ctx, skill.ScanOptions{
		Path: path, ReportPaths: opts.ReportPaths, Canaries: canaries, VaultHomeDir: v.HomeDir,
		VaultWorkDir: v.WorkDir, LLM: opts.LLM,
	})
	if err != nil {
		err = fmt.Errorf("scan skill: %w", err)
	}
	if result == nil {
		return nil, err
	}
	if kind == types.TargetKindSkill {
		r.TargetName = result.TargetName
	}
	r.Findings = append(r.Findings, result.Findings...)
	r.Timeline = append(r.Timeline, result.Timeline...)
	r.Coverage = &result.Coverage
	r.Summary = fmt.Sprintf("Scanned %s and recorded %s.", count(result.FilesScanned, "file"), count(len(r.Findings), "finding"))
	if errors.Is(err, skill.ErrNoScannableFiles) {
		r.Summary += " No eligible text files."
	}
	return r, err
}
