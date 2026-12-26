package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/kvx07/baitbox/internal/demo"
	"github.com/kvx07/baitbox/internal/engine"
	"github.com/kvx07/baitbox/internal/report"
	"github.com/kvx07/baitbox/internal/skill"
	"github.com/kvx07/baitbox/pkg/types"
)

const (
	exitSafe       = 0
	exitSuspicious = 1
	exitMalicious  = 2
	exitError      = 3

	defaultDetonateTimeout = 15 * time.Second
	defaultSARIFSchema     = "https://json.schemastore.org/sarif-2.1.0.json"
)

type stringSliceFlag []string

func (s *stringSliceFlag) String() string {
	return strings.Join(*s, ",")
}

func (s *stringSliceFlag) Set(value string) error {
	for _, part := range strings.Split(value, ",") {
		if item := strings.TrimSpace(part); item != "" {
			*s = append(*s, item)
		}
	}
	return nil
}

type sarifEnvelope struct {
	Schema  string            `json:"$schema"`
	Version string            `json:"version"`
	Runs    []json.RawMessage `json:"runs"`
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "__demo-mcp" {
		os.Exit(runDemoMCP(os.Args[2:], os.Stdin, os.Stdout, os.Stderr))
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		stop()
	}()

	os.Exit(run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printMainUsage(stderr)
		return exitError
	}

	switch args[0] {
	case "doctor":
		return runDoctor(ctx, args[1:], stdout, stderr)
	case "demo":
		return runDemo(ctx, args[1:], stdout, stderr)
	case "detonate":
		return runDetonate(ctx, args[1:], stdout, stderr)
	case "scan":
		return runScan(ctx, args[1:], stdout, stderr)
	case "__demo-mcp":
		return runDemoMCP(args[1:], stdin, stdout, stderr)
	case "version", "--version", "-version":
		return runVersion(args[1:], stdout, stderr)
	case "help", "-h", "--help":
		return runHelp(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "baitbox: unknown command %q\n\n", args[0])
		printMainUsage(stderr)
		return exitError
	}
}

func runDemo(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("demo", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	explain := fs.Bool("explain", false, "show scoring rationale and review guidance")
	formatStr := fs.String("format", string(report.FormatTerminal), "report format: terminal, json, sarif, or html")
	outputPath := fs.String("output", "", "write output to file path instead of stdout")
	noColor := fs.Bool("no-color", false, "disable ANSI colors in terminal output")
	verbose := fs.Bool("verbose", false, "include terminal metadata or static evidence in HTML")

	pos, err := parseFlagsFlexible(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printDemoUsage(stdout)
			return exitSafe
		}
		fmt.Fprintf(stderr, "baitbox demo: %v\n", err)
		return exitError
	}
	if len(pos) > 0 {
		fmt.Fprintf(stderr, "baitbox demo: unexpected argument %q\n", pos[0])
		return exitError
	}

	format, err := parseFormat(*formatStr)
	if err != nil {
		fmt.Fprintf(stderr, "baitbox demo: %v\n", err)
		return exitError
	}

	reports, err := engine.RunDemo(ctx)
	if err != nil {
		writeCommandError(stderr, "demo", err)
		return exitError
	}

	renderOpts := report.RenderOptions{
		NoColor: shouldDisableColor(*noColor, *outputPath),
		Verbose: *verbose,
	}

	if *explain {
		for _, r := range reports {
			report.Explain(r)
		}
	}
	var buf bytes.Buffer
	switch format {
	case report.FormatTerminal:
		err = renderDemoTerminal(&buf, reports, renderOpts)
	case report.FormatHTML:
		err = report.RenderHTML(&buf, reports, renderOpts)
	case report.FormatJSON:
		err = renderReportsJSON(&buf, reports)
	case report.FormatSARIF:
		err = renderReportsSARIF(&buf, reports, renderOpts)
	}
	if err != nil {
		fmt.Fprintf(stderr, "baitbox demo: render %s report: %v\n", format, err)
		return exitError
	}

	if err := writeOutput(stdout, *outputPath, buf.Bytes()); err != nil {
		fmt.Fprintf(stderr, "baitbox demo: %v\n", err)
		return exitError
	}
	return exitSafe
}

func runDetonate(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("detonate", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	mode := fs.String("isolate", "host", "host or docker")
	image := fs.String("image", "", "preloaded local image for Docker isolation")
	watchReads := fs.Bool("watch-reads", false, "record possible canary reads from file access times")
	timeout := fs.Duration("timeout", defaultDetonateTimeout, "maximum detonation timeout")
	var allowHosts stringSliceFlag
	fs.Var(&allowHosts, "allow-host", "allow outbound requests to host (repeatable or comma-separated)")
	explain := fs.Bool("explain", false, "show scoring rationale and review guidance")
	formatStr := fs.String("format", string(report.FormatTerminal), "report format: terminal, json, sarif, or html")
	outputPath := fs.String("output", "", "write output to file path instead of stdout")
	noColor := fs.Bool("no-color", false, "disable ANSI colors in terminal output")
	verbose := fs.Bool("verbose", false, "include terminal metadata or static evidence in HTML")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printDetonateUsage(stdout)
			return exitSafe
		}
		fmt.Fprintf(stderr, "baitbox detonate: %v\n", err)
		return exitError
	}

	if *timeout <= 0 {
		fmt.Fprintf(stderr, "baitbox detonate: --timeout must be greater than 0\n")
		return exitError
	}

	format, err := parseFormat(*formatStr)
	if err != nil {
		fmt.Fprintf(stderr, "baitbox detonate: %v\n", err)
		return exitError
	}

	cmdArgs := fs.Args()
	if len(cmdArgs) == 0 || strings.TrimSpace(cmdArgs[0]) == "" {
		fmt.Fprintf(stderr, "baitbox detonate: missing MCP server command (usage: baitbox detonate [flags] -- <command> [args...])\n")
		return exitError
	}

	rep, err := engine.DetonateMCP(ctx, engine.Options{
		Command:    cmdArgs,
		Isolation:  *mode,
		Image:      *image,
		WatchReads: *watchReads,
		Timeout:    *timeout,
		AllowHosts: []string(allowHosts),
	})
	if err != nil {
		writeCommandError(stderr, "detonate", err)
		if errors.Is(err, context.Canceled) {
			return exitError
		}
	}
	if rep == nil {
		if err == nil {
			fmt.Fprintln(stderr, "baitbox detonate: engine returned nil report")
			return exitError
		}
		rep = &types.Report{TargetKind: types.TargetKindMCP, TargetName: "MCP target", Incomplete: true, Isolation: *mode,
			Summary: "Incomplete. Could not start the probe. See stderr for details.", Findings: []types.Finding{}, BaitboxVer: engine.Version}
	}
	if *explain {
		report.Explain(rep)
	}
	renderOpts := report.RenderOptions{
		NoColor: shouldDisableColor(*noColor, *outputPath),
		Verbose: *verbose,
	}

	var buf bytes.Buffer
	if err := report.Render(&buf, rep, format, renderOpts); err != nil {
		fmt.Fprintf(stderr, "baitbox detonate: render %s report: %v\n", format, err)
		return exitError
	}
	if err := writeOutput(stdout, *outputPath, buf.Bytes()); err != nil {
		fmt.Fprintf(stderr, "baitbox detonate: %v\n", err)
		return exitError
	}

	if err != nil || rep.Incomplete {
		return exitError
	}
	return exitCodeForVerdict(rep.Verdict)
}

func runScan(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	explain := fs.Bool("explain", false, "show scoring rationale and review guidance")
	formatStr := fs.String("format", string(report.FormatTerminal), "report format: terminal, json, sarif, or html")
	outputPath := fs.String("output", "", "write output to file path instead of stdout")
	timeout := fs.Duration("timeout", 0, "optional maximum scan timeout")
	llmEndpoint := fs.String("llm-endpoint", "", "OpenAI-compatible API endpoint for simulated victim-agent testing")
	llmAPIKey := fs.String("llm-api-key", "", "API key for --llm-endpoint (or set BAITBOX_LLM_API_KEY / OPENAI_API_KEY)")
	llmModel := fs.String("llm-model", "", "model name for --llm-endpoint")
	noColor := fs.Bool("no-color", false, "disable ANSI colors in terminal output")
	verbose := fs.Bool("verbose", false, "include terminal metadata or static evidence in HTML")

	batch := fs.Bool("batch", false, "scan multiple targets in order")
	baselinePath := fs.String("baseline", "", "compare against a previous scan JSON report")
	rawSecrets := extractSensitiveArgValues(args, "llm-api-key")
	for _, ep := range extractSensitiveArgValues(args, "llm-endpoint") {
		if u, parseErr := url.Parse(ep); parseErr == nil && u.User != nil {
			if pw, ok := u.User.Password(); ok && pw != "" {
				rawSecrets = append(rawSecrets, pw)
			}
		}
	}

	pos, err := parseFlagsFlexible(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printScanUsage(stdout)
			return exitSafe
		}
		fmt.Fprintf(stderr, "baitbox scan: %s\n", redactSecrets(err.Error(), rawSecrets...))
		return exitError
	}

	if *timeout < 0 {
		fmt.Fprintf(stderr, "baitbox scan: --timeout must not be negative\n")
		return exitError
	}

	format, err := parseFormat(*formatStr)
	if err != nil {
		fmt.Fprintf(stderr, "baitbox scan: %v\n", err)
		return exitError
	}

	llmCfg, llmSecrets, err := buildLLMConfig(*llmEndpoint, *llmAPIKey, *llmModel)
	secrets := append(rawSecrets, llmSecrets...)
	if err != nil {
		fmt.Fprintf(stderr, "baitbox scan: %s\n", redactSecrets(err.Error(), secrets...))
		return exitError
	}

	if len(pos) == 0 || pos[0] == "" {
		fmt.Fprintf(stderr, "baitbox scan: missing target path or git URL (usage: baitbox scan [flags] <path-or-git-url>)\n")
		return exitError
	}
	if len(pos) > 1 && !*batch {
		fmt.Fprintln(stderr, "baitbox scan: use --batch for multiple targets")
		return exitError
	}
	if *batch && *baselinePath != "" {
		fmt.Fprintln(stderr, "baitbox scan: --baseline requires a single scan without --batch")
		return exitError
	}
	if *batch && llmCfg != nil {
		fmt.Fprintln(stderr, "baitbox scan: --batch is static only; use a single target for LLM simulation")
		return exitError
	}
	// Use the same path that writeOutput will rename into.
	if *outputPath != "" {
		*outputPath = filepath.Clean(*outputPath)
	}
	for _, target := range pos {
		if strings.TrimSpace(target) == "" || sameFile(target, *outputPath) || sameFile(target, *baselinePath) {
			fmt.Fprintln(stderr, "baitbox scan: target must be nonempty and distinct from report paths")
			return exitError
		}
		if u, e := url.Parse(target); e == nil && u.User != nil {
			if pw, ok := u.User.Password(); ok && pw != "" {
				secrets = append(secrets, pw)
			}
		}
	}
	if err := protectInputs(pos, *outputPath); err != nil {
		writeCommandError(stderr, "scan", err, secrets...)
		return exitError
	}
	var baseline *types.Report
	if *baselinePath != "" {
		if sameFile(*baselinePath, *outputPath) {
			fmt.Fprintln(stderr, "baitbox scan: baseline and output must be different files")
			return exitError
		}
		baseline, err = report.ReadBaseline(*baselinePath)
		if err != nil {
			writeCommandError(stderr, "scan", fmt.Errorf("baseline: %w", err), secrets...)
			return exitError
		}
	}
	opts := engine.Options{Timeout: *timeout, LLM: llmCfg, ReportPaths: []string{*outputPath, *baselinePath}}
	var reports []*types.Report
	code := exitSafe
	for i, target := range pos {
		r, scanErr := engine.ScanTarget(ctx, target, opts)
		if ctx.Err() != nil {
			writeCommandError(stderr, "scan", ctx.Err(), secrets...)
			return exitError
		}
		if scanErr != nil {
			code = exitError
			writeCommandError(stderr, "scan", fmt.Errorf("target %d: %w", i+1, scanErr), secrets...)
			if r == nil {
				// Do not echo a failed remote URL or credentials into a report.
				r = &types.Report{TargetName: fmt.Sprintf("Target %d", i+1), TargetKind: types.TargetKindSkill,
					Findings: []types.Finding{}, BaitboxVer: engine.Version, Incomplete: true,
					Summary: "Incomplete. Could not inspect this target. See stderr for details."}
			}
		} else {
			code = max(code, exitCodeForVerdict(r.Verdict))
			if baseline != nil {
				if err := report.Compare(r, baseline); err != nil {
					writeCommandError(stderr, "scan", err)
					return exitError
				}
			}
		}
		if *explain {
			report.Explain(r)
		}
		reports = append(reports, r)
	}
	var buf bytes.Buffer
	ro := report.RenderOptions{NoColor: shouldDisableColor(*noColor, *outputPath), Verbose: *verbose}
	switch {
	case !*batch:
		err = report.Render(&buf, reports[0], format, ro)
	case format == report.FormatHTML:
		err = report.RenderHTML(&buf, reports, ro)
	case format == report.FormatJSON:
		err = renderReportsJSON(&buf, reports)
	case format == report.FormatSARIF:
		err = renderReportsSARIF(&buf, reports, ro)
	default:
		for _, r := range reports {
			if err = report.Render(&buf, r, format, ro); err != nil {
				break
			}
		}
	}
	if err == nil {
		err = writeOutput(stdout, *outputPath, buf.Bytes())
	}
	if err != nil {
		writeCommandError(stderr, "scan", err, secrets...)
		return exitError
	}
	return code
}

// protectInputs catches accidentally choosing a source file inside a target
// as the output. Reusing an existing Baitbox report path is intentional.
func protectInputs(targets []string, output string) error {
	if output == "" {
		return nil
	}
	st, err := os.Lstat(output)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return errors.New("output must be a regular file")
	}
	// Compare actual directories, since different spellings may identify
	// the same directory on a case-insensitive or normalizing filesystem.
	var roots []os.FileInfo
	for _, target := range targets {
		if info, err := os.Stat(target); err == nil && info.IsDir() {
			roots = append(roots, info)
		}
	}
	if len(roots) == 0 {
		return nil
	}
	dest, err := filepath.EvalSymlinks(output)
	if err != nil {
		return err
	}
	dest, err = filepath.Abs(dest)
	if err != nil {
		return err
	}
	for dir := filepath.Dir(dest); ; dir = filepath.Dir(dir) {
		parent, err := os.Stat(dir)
		if err != nil {
			return err
		}
		for _, root := range roots {
			if !os.SameFile(root, parent) {
				continue
			}
			ok, err := report.IsArtifact(output)
			if err != nil || ok {
				return err
			}
			return errors.New("refusing to overwrite a source file inside the scan target, choose a separate report path")
		}
		if dir == filepath.Dir(dir) {
			break
		}
	}
	return nil
}

func sameFile(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	if filepath.Clean(a) == filepath.Clean(b) {
		return true
	}
	x, err := os.Stat(a)
	if err != nil {
		return false
	}
	y, err := os.Stat(b)
	return err == nil && os.SameFile(x, y)
}

func runDemoMCP(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) != 1 || strings.TrimSpace(args[0]) == "" {
		fmt.Fprintf(stderr, "baitbox __demo-mcp: expected scenario ID\n")
		return exitError
	}
	if err := demo.RunMCPServer(args[0], stdin, stdout); err != nil {
		fmt.Fprintf(stderr, "baitbox __demo-mcp: %v\n", err)
		return exitError
	}
	return exitSafe
}

func runVersion(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		if args[0] == "-h" || args[0] == "--help" {
			fmt.Fprintln(stdout, "Usage: baitbox version")
			return exitSafe
		}
		fmt.Fprintf(stderr, "baitbox version: unexpected argument %q\n", args[0])
		return exitError
	}
	ver := strings.TrimSpace(engine.Version)
	if ver == "" {
		ver = "dev"
	}
	fmt.Fprintf(stdout, "baitbox %s\n", ver)
	return exitSafe
}

func runHelp(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printMainUsage(stdout)
		return exitSafe
	}
	switch args[0] {
	case "doctor":
		printDoctorUsage(stdout)
	case "demo":
		printDemoUsage(stdout)
	case "detonate":
		printDetonateUsage(stdout)
	case "scan":
		printScanUsage(stdout)
	case "version":
		fmt.Fprintln(stdout, "Usage: baitbox version")
	default:
		fmt.Fprintf(stderr, "baitbox help: unknown command %q\n\n", args[0])
		printMainUsage(stderr)
		return exitError
	}
	return exitSafe
}

func parseFormat(raw string) (report.Format, error) {
	switch f := report.Format(strings.ToLower(strings.TrimSpace(raw))); f {
	case report.FormatTerminal, report.FormatJSON, report.FormatSARIF, report.FormatHTML:
		return f, nil
	default:
		return "", fmt.Errorf("unsupported format %q (expected terminal, json, sarif, or html)", raw)
	}
}

func shouldDisableColor(noColor bool, outputPath string) bool {
	if noColor || outputPath != "" {
		return true
	}
	return os.Getenv("NO_COLOR") != ""
}

func exitCodeForVerdict(v types.Verdict) int {
	switch v {
	case types.VerdictSafe:
		return exitSafe
	case types.VerdictSuspicious:
		return exitSuspicious
	case types.VerdictMalicious:
		return exitMalicious
	default:
		return exitError
	}
}

func writeOutput(stdout io.Writer, outputPath string, data []byte) error {
	if outputPath == "" {
		_, err := stdout.Write(data)
		return err
	}
	cleanPath := filepath.Clean(outputPath)
	if dir := filepath.Dir(cleanPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create output directory: %w", err)
		}
	}
	if st, err := os.Lstat(cleanPath); err == nil && !st.Mode().IsRegular() {
		return errors.New("output must be a regular file")
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	// Replace the directory entry, never truncate a linked input or leave
	// a half-written baseline. CreateTemp also restricts new reports to 0600.
	tmp, err := os.CreateTemp(filepath.Dir(cleanPath), ".baitbox-report-*")
	if err != nil {
		return fmt.Errorf("create output: %w", err)
	}
	defer os.Remove(tmp.Name())
	_, writeErr := tmp.Write(data)
	if err := errors.Join(writeErr, tmp.Close()); err != nil {
		return fmt.Errorf("write output: %w", err)
	}
	if err := os.Rename(tmp.Name(), cleanPath); err != nil {
		return fmt.Errorf("replace output: %w", err)
	}
	return nil
}

func renderDemoTerminal(w io.Writer, reports []*types.Report, opts report.RenderOptions) error {
	clean := nonNilReports(reports)
	for _, r := range clean {
		if err := report.Render(w, r, report.FormatTerminal, opts); err != nil {
			return err
		}
		if _, err := io.WriteString(w, "\n"); err != nil {
			return err
		}
	}
	return report.RenderDemoSummary(w, clean, opts)
}

func renderReportsJSON(w io.Writer, reports []*types.Report) error {
	clean := nonNilReports(reports)
	out, err := json.MarshalIndent(clean, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal demo json: %w", err)
	}
	out = append(out, '\n')
	_, err = w.Write(out)
	return err
}

func renderReportsSARIF(w io.Writer, reports []*types.Report, opts report.RenderOptions) error {
	merged := sarifEnvelope{
		Schema:  defaultSARIFSchema,
		Version: "2.1.0",
		Runs:    make([]json.RawMessage, 0, len(reports)),
	}
	for _, r := range nonNilReports(reports) {
		var buf bytes.Buffer
		if err := report.Render(&buf, r, report.FormatSARIF, opts); err != nil {
			return err
		}
		var single sarifEnvelope
		if err := json.Unmarshal(buf.Bytes(), &single); err != nil {
			return fmt.Errorf("decode sarif document: %w", err)
		}
		if single.Schema != "" {
			merged.Schema = single.Schema
		}
		if single.Version != "" {
			merged.Version = single.Version
		}
		merged.Runs = append(merged.Runs, single.Runs...)
	}

	out, err := json.MarshalIndent(merged, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal sarif document: %w", err)
	}
	out = append(out, '\n')
	_, err = w.Write(out)
	return err
}

func nonNilReports(reports []*types.Report) []*types.Report {
	clean := make([]*types.Report, 0, len(reports))
	for _, r := range reports {
		if r != nil {
			clean = append(clean, r)
		}
	}
	return clean
}

// parseFlagsFlexible allows flags to appear before or after positional arguments
// (for example, `baitbox scan ./SKILL.md --llm-endpoint ...`) while still honoring
// `--` as the end-of-flags delimiter.
func parseFlagsFlexible(fs *flag.FlagSet, args []string) ([]string, error) {
	flagArgs := make([]string, 0, len(args))
	var positional []string

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			positional = append(positional, args[i+1:]...)
			break
		}
		if strings.HasPrefix(arg, "-") && arg != "-" {
			flagArgs = append(flagArgs, arg)
			trimmed := strings.TrimPrefix(arg, "-")
			trimmed = strings.TrimPrefix(trimmed, "-")
			name, _, hasEq := strings.Cut(trimmed, "=")
			if !hasEq {
				if f := fs.Lookup(name); f != nil && !isBoolFlag(f) {
					if i+1 < len(args) {
						i++
						flagArgs = append(flagArgs, args[i])
					}
				}
			}
			continue
		}
		positional = append(positional, arg)
	}

	if err := fs.Parse(flagArgs); err != nil {
		return nil, err
	}
	positional = append(positional, fs.Args()...)
	return positional, nil
}

func isBoolFlag(f *flag.Flag) bool {
	bf, ok := f.Value.(interface{ IsBoolFlag() bool })
	return ok && bf.IsBoolFlag()
}

func buildLLMConfig(endpoint, apiKey, model string) (*skill.LLMConfig, []string, error) {
	endpoint = strings.TrimSpace(endpoint)
	apiKey = strings.TrimSpace(apiKey)
	model = strings.TrimSpace(model)

	if endpoint == "" && apiKey == "" && model == "" {
		return nil, nil, nil
	}

	var secrets []string
	if apiKey != "" {
		secrets = append(secrets, apiKey)
	} else if envKey := strings.TrimSpace(os.Getenv("BAITBOX_LLM_API_KEY")); envKey != "" {
		apiKey = envKey
		secrets = append(secrets, apiKey)
	} else if envKey := strings.TrimSpace(os.Getenv("OPENAI_API_KEY")); envKey != "" {
		apiKey = envKey
		secrets = append(secrets, apiKey)
	}

	if endpoint == "" {
		return nil, secrets, errors.New("--llm-endpoint is required when LLM simulation flags are set")
	}
	u, err := url.Parse(endpoint)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, secrets, errors.New("invalid --llm-endpoint: expected an http:// or https:// URL")
	}
	if u.User != nil {
		if pw, ok := u.User.Password(); ok && pw != "" {
			secrets = append(secrets, pw)
		}
	}
	if apiKey == "" {
		return nil, secrets, errors.New("--llm-api-key (or BAITBOX_LLM_API_KEY / OPENAI_API_KEY) is required when --llm-endpoint is set")
	}
	if model == "" {
		return nil, secrets, errors.New("--llm-model is required when --llm-endpoint is set")
	}

	return &skill.LLMConfig{
		Endpoint: endpoint,
		APIKey:   apiKey,
		Model:    model,
	}, secrets, nil
}

func extractSensitiveArgValues(args []string, flagName string) []string {
	var secrets []string
	shortPrefix := "-" + flagName + "="
	longPrefix := "--" + flagName + "="
	shortFlag := "-" + flagName
	longFlag := "--" + flagName

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			break
		}
		switch {
		case strings.HasPrefix(arg, longPrefix):
			if val := strings.TrimSpace(arg[len(longPrefix):]); val != "" {
				secrets = append(secrets, val)
			}
		case strings.HasPrefix(arg, shortPrefix):
			if val := strings.TrimSpace(arg[len(shortPrefix):]); val != "" {
				secrets = append(secrets, val)
			}
		case arg == longFlag || arg == shortFlag:
			if i+1 < len(args) {
				i++
				if val := strings.TrimSpace(args[i]); val != "" {
					secrets = append(secrets, val)
				}
			}
		}
	}
	return secrets
}

func redactSecrets(msg string, secrets ...string) string {
	out := msg
	for _, s := range secrets {
		if s == "" {
			continue
		}
		out = strings.ReplaceAll(out, s, "[REDACTED]")
		if esc := url.QueryEscape(s); esc != "" && esc != s {
			out = strings.ReplaceAll(out, esc, "[REDACTED]")
		}
	}
	return out
}

func writeCommandError(stderr io.Writer, subcmd string, err error, secrets ...string) {
	if errors.Is(err, context.Canceled) {
		fmt.Fprintf(stderr, "baitbox %s: interrupted\n", subcmd)
		return
	}
	fmt.Fprintf(stderr, "baitbox %s: %s\n", subcmd, report.TerminalText(redactSecrets(err.Error(), secrets...)))
}

func printMainUsage(w io.Writer) {
	fmt.Fprint(w, `Baitbox - Inspect MCP servers and AI Agent Skills with a disposable canary vault.

Usage:
  baitbox <command> [flags] [args]

Commands:
  doctor      Check local isolation and scanning capabilities
  demo        Run 5 built-in live security demos (4 attacks + 1 clean control)
  detonate    Probe an MCP server on the host or in a local Docker image
  scan        Scan a local Agent Skill (SKILL.md / directory) or remote Git/GitHub URL
  version     Print Baitbox version information
  help        Show help for a command

Exit Codes:
  0  SAFE (or demo/doctor/help/version succeeded)
  1  SUSPICIOUS
  2  MALICIOUS
  3  CLI usage or runtime error

Run "baitbox help <command>" for command-specific flags.
`)
}

func printDemoUsage(w io.Writer) {
	fmt.Fprint(w, `Usage:
  baitbox demo [flags]

Run all 5 built-in live security demos (4 attacks + 1 clean control) with zero external runtimes.

Flags:
  --format string   Report format: terminal, json, sarif, or html (default "terminal")
  --output string   Write output to file path instead of stdout
  --no-color        Disable ANSI colors in terminal output
  --explain         Explain score, evidence type and review steps
  --verbose         Include terminal metadata or static evidence in HTML
`)
}

func printDetonateUsage(w io.Writer) {
	fmt.Fprint(w, `Usage:
  baitbox detonate [flags] -- <command> [args...]

Host mode executes the command as your OS user. Use an isolated VM for
untrusted code. Docker mode requires a local image and disables networking.

Flags:
  --timeout duration     Maximum detonation timeout (default 15s)
  --isolate mode         Run on the host (default) or use docker with networking off
  --image name           Preloaded local Linux image for --isolate docker
  --watch-reads          Add advisory canary access time hints (no risk points)
  --allow-host host      Allow outbound requests to host (repeatable or comma-separated)
  --format string        Report format: terminal, json, sarif, or html (default "terminal")
  --output string        Write output to file path instead of stdout
  --no-color             Disable ANSI colors in terminal output
  --explain              Explain score, evidence type and review steps
  --verbose              Include terminal metadata or static evidence in HTML

Examples:
  baitbox detonate -- ./baitbox __demo-mcp clean-calculator-mcp
  baitbox detonate --isolate docker --image local-server:reviewed -- /app/server
`)
}

func printScanUsage(w io.Writer) {
	fmt.Fprint(w, `Usage:
  baitbox scan [flags] <path-or-git-url>

Scan a local Agent Skill (SKILL.md / directory) or safely shallow-clone a remote Git/GitHub URL.

Flags:
  --format string        Report format: terminal, json, sarif, or html (default "terminal")
  --output string        Write output to file path instead of stdout
  --batch                Accept multiple targets; return the highest exit code
  --baseline file        Compare with a single previous scan JSON, retaining all findings
  --timeout duration     Optional maximum scan timeout per target
  --llm-endpoint url     OpenAI-compatible API endpoint for simulated victim-agent testing
  --llm-api-key key      API key for --llm-endpoint (or BAITBOX_LLM_API_KEY / OPENAI_API_KEY)
  --llm-model model      Model name for --llm-endpoint
  --no-color             Disable ANSI colors in terminal output
  --explain              Explain score, evidence type and review steps
  --verbose              Include terminal metadata or static evidence in HTML

Examples:
  baitbox scan --batch --format html --output review.html ./first ./second
  baitbox scan --baseline previous.json --explain ./project
  baitbox scan ./path/to/SKILL.md
  baitbox scan https://github.com/owner/repo/tree/main/skills/my-skill
`)
}
