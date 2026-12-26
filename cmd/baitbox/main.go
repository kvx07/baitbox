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

	formatStr := fs.String("format", string(report.FormatTerminal), "report format: terminal, json, or sarif")
	outputPath := fs.String("output", "", "write output to file path instead of stdout")
	noColor := fs.Bool("no-color", false, "disable ANSI colors in terminal output")
	verbose := fs.Bool("verbose", false, "include verbose forensic metadata in terminal output")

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

	var buf bytes.Buffer
	switch format {
	case report.FormatTerminal:
		err = renderDemoTerminal(&buf, reports, renderOpts)
	case report.FormatJSON:
		err = renderDemoJSON(&buf, reports)
	case report.FormatSARIF:
		err = renderDemoSARIF(&buf, reports, renderOpts)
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

	timeout := fs.Duration("timeout", defaultDetonateTimeout, "maximum detonation timeout")
	var allowHosts stringSliceFlag
	fs.Var(&allowHosts, "allow-host", "allow outbound requests to host (repeatable or comma-separated)")
	formatStr := fs.String("format", string(report.FormatTerminal), "report format: terminal, json, or sarif")
	outputPath := fs.String("output", "", "write output to file path instead of stdout")
	noColor := fs.Bool("no-color", false, "disable ANSI colors in terminal output")
	verbose := fs.Bool("verbose", false, "include verbose forensic metadata in terminal output")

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
		Timeout:    *timeout,
		AllowHosts: []string(allowHosts),
	})
	if err != nil {
		if rep != nil && !errors.Is(err, context.Canceled) {
			renderOpts := report.RenderOptions{
				NoColor: shouldDisableColor(*noColor, *outputPath),
				Verbose: *verbose,
			}
			var buf bytes.Buffer
			if renderErr := report.Render(&buf, rep, format, renderOpts); renderErr == nil {
				_ = writeOutput(stdout, *outputPath, buf.Bytes())
			}
		}
		writeCommandError(stderr, "detonate", err)
		return exitError
	}
	if rep == nil {
		fmt.Fprintf(stderr, "baitbox detonate: engine returned nil report\n")
		return exitError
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

	return exitCodeForVerdict(rep.Verdict)
}

func runScan(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	formatStr := fs.String("format", string(report.FormatTerminal), "report format: terminal, json, or sarif")
	outputPath := fs.String("output", "", "write output to file path instead of stdout")
	timeout := fs.Duration("timeout", 0, "optional maximum scan timeout")
	llmEndpoint := fs.String("llm-endpoint", "", "OpenAI-compatible API endpoint for simulated victim-agent testing")
	llmAPIKey := fs.String("llm-api-key", "", "API key for --llm-endpoint (or set BAITBOX_LLM_API_KEY / OPENAI_API_KEY)")
	llmModel := fs.String("llm-model", "", "model name for --llm-endpoint")
	noColor := fs.Bool("no-color", false, "disable ANSI colors in terminal output")
	verbose := fs.Bool("verbose", false, "include verbose forensic metadata in terminal output")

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
	if len(pos) > 1 {
		fmt.Fprintf(stderr, "baitbox scan: expected 1 target path or git URL, got %d\n", len(pos))
		return exitError
	}
	if u, parseErr := url.Parse(pos[0]); parseErr == nil && u.User != nil {
		if pw, ok := u.User.Password(); ok && pw != "" {
			secrets = append(secrets, pw)
		}
	}

	scanCtx := ctx
	var cancel context.CancelFunc
	if *timeout > 0 {
		scanCtx, cancel = context.WithTimeout(ctx, *timeout)
		defer cancel()
	}

	rep, err := engine.ScanTarget(scanCtx, pos[0], engine.Options{
		Timeout: *timeout,
		LLM:     llmCfg,
	})
	if err != nil {
		if rep != nil && !errors.Is(err, context.Canceled) {
			renderOpts := report.RenderOptions{
				NoColor: shouldDisableColor(*noColor, *outputPath),
				Verbose: *verbose,
			}
			var buf bytes.Buffer
			if renderErr := report.Render(&buf, rep, format, renderOpts); renderErr == nil {
				_ = writeOutput(stdout, *outputPath, buf.Bytes())
			}
		}
		writeCommandError(stderr, "scan", err, secrets...)
		return exitError
	}
	if rep == nil {
		fmt.Fprintf(stderr, "baitbox scan: engine returned nil report\n")
		return exitError
	}

	renderOpts := report.RenderOptions{
		NoColor: shouldDisableColor(*noColor, *outputPath),
		Verbose: *verbose,
	}

	var buf bytes.Buffer
	if err := report.Render(&buf, rep, format, renderOpts); err != nil {
		fmt.Fprintf(stderr, "baitbox scan: render %s report: %s\n", format, redactSecrets(err.Error(), secrets...))
		return exitError
	}
	if err := writeOutput(stdout, *outputPath, buf.Bytes()); err != nil {
		fmt.Fprintf(stderr, "baitbox scan: %s\n", redactSecrets(err.Error(), secrets...))
		return exitError
	}

	return exitCodeForVerdict(rep.Verdict)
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
	case report.FormatTerminal, report.FormatJSON, report.FormatSARIF:
		return f, nil
	default:
		return "", fmt.Errorf("unsupported format %q (expected terminal, json, or sarif)", raw)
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
	if err := os.WriteFile(cleanPath, data, 0o644); err != nil {
		return fmt.Errorf("write output file %q: %w", cleanPath, err)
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

func renderDemoJSON(w io.Writer, reports []*types.Report) error {
	clean := nonNilReports(reports)
	out, err := json.MarshalIndent(clean, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal demo json: %w", err)
	}
	out = append(out, '\n')
	_, err = w.Write(out)
	return err
}

func renderDemoSARIF(w io.Writer, reports []*types.Report, opts report.RenderOptions) error {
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
	fmt.Fprintf(stderr, "baitbox %s: %s\n", subcmd, redactSecrets(err.Error(), secrets...))
}

func printMainUsage(w io.Writer) {
	fmt.Fprint(w, `Baitbox - Canary honeypot sandbox for untrusted MCP servers and AI Agent Skills.

Usage:
  baitbox <command> [flags] [args]

Commands:
  demo        Run 5 built-in live security demos (4 attacks + 1 clean control)
  detonate    Detonate an untrusted MCP server inside the canary honeypot
  scan        Scan a local Agent Skill (SKILL.md / directory) or remote Git/GitHub URL
  version     Print Baitbox version information
  help        Show help for a command

Exit Codes:
  0  SAFE (or demo/help/version succeeded)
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
  --format string   Report format: terminal, json, or sarif (default "terminal")
  --output string   Write output to file path instead of stdout
  --no-color        Disable ANSI colors in terminal output
  --verbose         Include verbose forensic metadata in terminal output
`)
}

func printDetonateUsage(w io.Writer) {
	fmt.Fprint(w, `Usage:
  baitbox detonate [flags] -- <command> [args...]

Detonate an untrusted MCP server inside an ephemeral canary-laced honeypot.

Flags:
  --timeout duration     Maximum detonation timeout (default 15s)
  --allow-host host      Allow outbound requests to host (repeatable or comma-separated)
  --format string        Report format: terminal, json, or sarif (default "terminal")
  --output string        Write output to file path instead of stdout
  --no-color             Disable ANSI colors in terminal output
  --verbose              Include verbose forensic metadata in terminal output

Example:
  baitbox detonate -- npx -y @some/mcp-server
`)
}

func printScanUsage(w io.Writer) {
	fmt.Fprint(w, `Usage:
  baitbox scan [flags] <path-or-git-url>

Scan a local Agent Skill (SKILL.md / directory) or safely shallow-clone a remote Git/GitHub URL.

Flags:
  --format string        Report format: terminal, json, or sarif (default "terminal")
  --output string        Write output to file path instead of stdout
  --timeout duration     Optional maximum scan timeout
  --llm-endpoint url     OpenAI-compatible API endpoint for simulated victim-agent testing
  --llm-api-key key      API key for --llm-endpoint (or BAITBOX_LLM_API_KEY / OPENAI_API_KEY)
  --llm-model model      Model name for --llm-endpoint
  --no-color             Disable ANSI colors in terminal output
  --verbose              Include verbose forensic metadata in terminal output

Examples:
  baitbox scan ./path/to/SKILL.md
  baitbox scan https://github.com/owner/repo/tree/main/skills/my-skill
`)
}
