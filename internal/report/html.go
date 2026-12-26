package report

import (
	"crypto/rand"
	_ "embed"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/url"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/kvx07/baitbox/pkg/types"
)

//go:embed report.html
var htmlSource string

var htmlPage = template.Must(template.New("audit").Funcs(template.FuncMap{
	"duration": formatDuration,
	"lower":    strings.ToLower,
	"label":    func(s string) string { return strings.ReplaceAll(strings.ToLower(s), "_", " ") },
}).Parse(htmlSource))

type dashboard struct {
	Nonce, Date, Version                              string
	Malicious, Suspicious, Safe, Incomplete, Findings int
	Runs                                              []htmlRun
}

type htmlRun struct {
	Isolation, ReadMonitor                         string
	Index, Score, Canaries, ActivityCount, Omitted int
	Name, Kind, Verdict, Summary                   string
	Duration                                       int64
	Assessment                                     *types.Assessment
	Comparison                                     *types.Comparison
	Coverage                                       *types.Coverage
	Findings                                       []htmlFinding
	Events                                         []htmlEvent
	Connections                                    []htmlConnection
	Files                                          []types.FileChange
}

type htmlFinding struct {
	Rule, Severity, Title, Description, Location, Evidence, State, Occurrences string
	Explanation                                                                *types.Explanation
}

type htmlEvent struct {
	Time, Source, Action, Detail string
}

type htmlConnection struct {
	Host, Method string
	Blocked      bool
	Canaries     int
}

// Remove direction controls and escape codes which can disguise filenames.
// HTML escaping itself is left to html/template for every field.
func visibleText(s string) string {
	const maxBytes = 1024
	suffix := ""
	if len(s) > maxBytes {
		s = s[:maxBytes]
		for len(s) > 0 {
			r, size := utf8.DecodeLastRuneInString(s)
			if r != utf8.RuneError || size > 1 {
				break
			}
			s = s[:len(s)-1]
		}
		suffix = "…"
	}
	return strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cf, r) || (unicode.IsControl(r) && r != '\n' && r != '\t') {
			return '�'
		}
		return r
	}, s) + suffix
}

func publicLocation(f types.Finding) string {
	path := f.SourcePath()
	if strings.Contains(path, "://") {
		u, err := url.Parse(path)
		if err != nil || u.Hostname() == "" {
			return "Network endpoint"
		}
		path = u.Hostname()
	}
	if line := f.Metadata["start_line"]; line != "" {
		path += ":" + line
		if end := f.Metadata["end_line"]; end != "" && end != line {
			path += "–" + end
		}
	}
	return visibleText(path)
}

func projectRun(r *types.Report, index int, verbose bool) htmlRun {
	// Explain and sort a copy. Rendering must not change the JSON/SARIF result.
	view := *r
	view.Findings = slices.Clone(r.Findings)
	Explain(&view)
	slices.SortStableFunc(view.Findings, func(a, b types.Finding) int {
		return severityRank(a.Severity) - severityRank(b.Severity)
	})
	run := htmlRun{Isolation: r.Isolation, ReadMonitor: r.ReadMonitor, Index: index, Name: visibleText(r.TargetName), Kind: strings.ToUpper(string(r.TargetKind)),
		Verdict: string(r.Verdict), Summary: visibleText(r.Summary), Score: clampScore(r.RiskScore), Duration: r.DurationMs,
		Assessment: view.Assessment, Coverage: r.Coverage, Comparison: r.Comparison, Canaries: r.CanariesCount, ActivityCount: len(r.Timeline)}
	if r.Incomplete || run.Verdict == "" {
		run.Verdict = "INCOMPLETE"
	}
	for _, f := range view.Findings {
		finding := htmlFinding{Rule: f.RuleID, Severity: string(f.Severity), Title: visibleText(f.Title),
			Description: visibleText(f.Description), Location: publicLocation(f), Explanation: f.Explanation,
			State: f.BaselineState, Occurrences: f.Metadata["occurrences"]}
		if verbose && r.TargetKind != types.TargetKindMCP && f.Explanation.Basis == "heuristic" {
			finding.Evidence = visibleText(f.Evidence)
		}
		run.Findings = append(run.Findings, finding)
	}
	// Very large repositories can have tens of thousands of SCAN_FILE events.
	// Keep the beginning and end. JSON is the complete machine-readable log.
	for i, e := range r.Timeline {
		if i >= 150 && i < len(r.Timeline)-100 {
			run.Omitted++
			continue
		}
		detail := ""
		switch e.Action {
		case "SCAN_FILE", "SUPPRESSION_SUMMARY", "PLANT_CANARY", "MCP_TOOLS_LIST", "MCP_TOOL_CALL", "ISOLATION", "POSSIBLE_CANARY_READ":
			detail = visibleText(e.Detail)
		}
		elapsed := "—"
		if !r.StartedAt.IsZero() && !e.Timestamp.IsZero() {
			elapsed = fmt.Sprintf("+%d ms", max(0, e.Timestamp.Sub(r.StartedAt).Milliseconds()))
		}
		run.Events = append(run.Events, htmlEvent{elapsed, e.Source, e.Action, detail})
	}
	for _, n := range r.NetworkEvents {
		host := n.Host
		if u, err := url.Parse(n.URL); err == nil && u.Hostname() != "" {
			host = u.Hostname()
		}
		if strings.ContainsAny(host, "@/?#") {
			host = "Network endpoint"
		}
		run.Connections = append(run.Connections, htmlConnection{visibleText(host), visibleText(n.Method), n.Blocked, len(n.LeakedCanaries)})
	}
	for _, f := range r.FileChanges {
		if f.ChangeType == "accessed" {
			f.ChangeType = "Possible read"
		}
		run.Files = append(run.Files, types.FileChange{Path: visibleText(f.Path), ChangeType: f.ChangeType, IsCanary: f.IsCanary, IsPersistence: f.IsPersistence})
	}
	return run
}

// RenderHTML produces a self-contained document. The script has no embedded
// report data. The nonce authorizes only the local filtering and print controls.
func RenderHTML(w io.Writer, reports []*types.Report, opts RenderOptions) error {
	if w == nil || len(reports) == 0 {
		return errors.New("HTML report needs a writer and at least one target")
	}
	d := dashboard{Nonce: rand.Text()}
	for i, r := range reports {
		if r == nil {
			return errors.New("HTML report includes a nil target")
		}
		if i == 0 {
			d.Version = r.BaitboxVer
		}
		if d.Date == "" && !r.StartedAt.IsZero() {
			d.Date = r.StartedAt.UTC().Format("02 Jan 2006  ·  15:04:05 UTC")
		}
		run := projectRun(r, i+1, opts.Verbose)
		switch run.Verdict {
		case "SAFE":
			d.Safe++
		case "MALICIOUS":
			d.Malicious++
		case "SUSPICIOUS":
			d.Suspicious++
		default:
			d.Incomplete++
		}
		d.Findings += len(r.Findings)
		d.Runs = append(d.Runs, run)
	}
	return htmlPage.Execute(w, d)
}
