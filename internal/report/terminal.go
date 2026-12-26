package report

import (
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/kvx07/baitbox/pkg/types"
)

// TerminalText makes controls and invisible formatting in untrusted fields
// visible, including embedded newlines that could start a fake log entry.
// Baitbox's own colors are added only after escaping each field.
func TerminalText(text string) string {
	var b strings.Builder
	from := 0
	for i, r := range text {
		if !unicode.IsControl(r) && !unicode.Is(unicode.Cf, r) && r != '\u2028' && r != '\u2029' {
			continue
		}
		b.WriteString(text[from:i])
		quoted := strconv.QuoteRune(r)
		b.WriteString(quoted[1 : len(quoted)-1])
		from = i + utf8.RuneLen(r)
	}
	if from == 0 {
		return text
	}
	b.WriteString(text[from:])
	return b.String()
}

const terminalInnerWidth = 76

type styler struct {
	on bool
}

func (s styler) paint(code, text string) string {
	if !s.on || text == "" || code == "" {
		return text
	}
	return "\x1b[" + code + "m" + text + "\x1b[0m"
}

func verdictStyle(v types.Verdict) string {
	switch v {
	case types.VerdictSafe:
		return "1;32"
	case types.VerdictSuspicious:
		return "1;33"
	case types.VerdictMalicious:
		return "1;31"
	default:
		return "1;37"
	}
}

func severityStyle(sev types.Severity) string {
	switch sev {
	case types.SeverityCritical:
		return "1;31"
	case types.SeverityHigh:
		return "1;35"
	case types.SeverityMedium:
		return "1;33"
	case types.SeverityLow:
		return "1;36"
	case types.SeverityInfo:
		return "2;37"
	default:
		return "0"
	}
}

func severityRank(sev types.Severity) int {
	switch sev {
	case types.SeverityCritical:
		return 0
	case types.SeverityHigh:
		return 1
	case types.SeverityMedium:
		return 2
	case types.SeverityLow:
		return 3
	case types.SeverityInfo:
		return 4
	default:
		return 5
	}
}

func clampScore(score int) int {
	if score < 0 {
		return 0
	}
	if score > 100 {
		return 100
	}
	return score
}

func riskBar(score int) string {
	score = clampScore(score)
	filled := (score*20 + 50) / 100
	if filled < 0 {
		filled = 0
	}
	if filled > 20 {
		filled = 20
	}
	return "[" + strings.Repeat("█", filled) + strings.Repeat("░", 20-filled) + "]"
}

func formatDuration(ms int64) string {
	if ms <= 0 {
		return "0ms"
	}
	if ms < 1000 {
		return fmt.Sprintf("%dms", ms)
	}
	return fmt.Sprintf("%.2fs", float64(ms)/1000)
}

func formatTimestamp(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.Format(time.RFC3339)
}

func boxLine(left, fill, right string, width int) string {
	return left + strings.Repeat(fill, width) + right
}

func padRight(s string, width int) string {
	n := utf8.RuneCountInString(s)
	if n >= width {
		return s
	}
	return s + strings.Repeat(" ", width-n)
}

func renderTerminal(w io.Writer, r *types.Report, opts RenderOptions) error {
	s := styler{on: !opts.NoColor}
	var sb strings.Builder

	divider := strings.Repeat("─", terminalInnerWidth)
	accent := "1;36"

	// Header box.
	sb.WriteString(s.paint(accent, boxLine("╔", "═", "╗", terminalInnerWidth)) + "\n")
	sb.WriteString(s.paint(accent, "║") + s.paint("1;37", padRight("  BAITBOX FORENSIC REPORT", terminalInnerWidth)) + s.paint(accent, "║") + "\n")
	sb.WriteString(s.paint(accent, boxLine("╚", "═", "╝", terminalInnerWidth)) + "\n")

	targetName := TerminalText(r.TargetName)
	if targetName == "" {
		targetName = "(unnamed target)"
	}
	kind := TerminalText(string(r.TargetKind))
	if kind == "" {
		kind = "unknown"
	}
	fmt.Fprintf(&sb, "  Target           : %s\n", s.paint("1;37", targetName))
	fmt.Fprintf(&sb, "  Kind             : %s\n", kind)
	if r.Isolation != "" {
		fmt.Fprintf(&sb, "  Isolation        : %s\n", TerminalText(r.Isolation))
	}
	if r.ReadMonitor != "" {
		fmt.Fprintf(&sb, "  Read hints       : %s (advisory)\n", TerminalText(r.ReadMonitor))
	}
	if r.TargetCommand != "" {
		fmt.Fprintf(&sb, "  Command          : %s\n", TerminalText(r.TargetCommand))
	}
	if !r.StartedAt.IsZero() {
		fmt.Fprintf(&sb, "  Started          : %s\n", formatTimestamp(r.StartedAt))
	}
	if opts.Verbose && !r.CompletedAt.IsZero() {
		fmt.Fprintf(&sb, "  Completed        : %s\n", formatTimestamp(r.CompletedAt))
	}
	fmt.Fprintf(&sb, "  Duration         : %s\n", formatDuration(r.DurationMs))
	fmt.Fprintf(&sb, "  Canaries planted : %d\n", r.CanariesCount)
	if c := r.Coverage; c != nil {
		fmt.Fprintf(&sb, "  Coverage         : %d scanned, %d skipped, %d excluded directories\n", c.FilesScanned, c.FilesSkipped, c.DirectoriesSkipped)
		if len(c.SkippedByReason) > 0 {
			fmt.Fprintf(&sb, "  Skipped by reason: %v\n", c.SkippedByReason)
		}
	}
	if r.BaitboxVer != "" {
		fmt.Fprintf(&sb, "  Baitbox version  : %s\n", TerminalText(r.BaitboxVer))
	}
	sb.WriteString("\n")

	// Verdict banner.
	sb.WriteString(s.paint(accent, divider) + "\n")
	score := clampScore(r.RiskScore)
	verdict := TerminalText(string(r.Verdict))
	if r.Incomplete {
		verdict = "INCOMPLETE"
	} else if verdict == "" {
		verdict = "UNKNOWN"
	}
	verdictLine := fmt.Sprintf("  VERDICT  %s %d/100  %s", riskBar(score), score, verdict)
	sb.WriteString(s.paint(verdictStyle(r.Verdict), verdictLine) + "\n")
	if a := r.Assessment; a != nil {
		fmt.Fprintf(&sb, "  Why: %s\n  Evidence: %d observed, %d simulated, %d heuristic. Strongest per rule: %d/100.\n", a.Reason, a.Observed, a.Simulated, a.Heuristic, a.DistinctRuleScore)
	}
	if c := r.Comparison; c != nil {
		fmt.Fprintf(&sb, "  Baseline: %d new, %d unchanged, %d absent\n", c.New, c.Unchanged, c.Absent)
	}
	if r.Summary != "" {
		sb.WriteString(fmt.Sprintf("  Summary: %s\n", TerminalText(r.Summary)))
	}
	sb.WriteString(s.paint(accent, divider) + "\n")
	sb.WriteString("\n")

	// Findings ordered by severity (stable within equal severity).
	findings := make([]types.Finding, len(r.Findings))
	copy(findings, r.Findings)
	sort.SliceStable(findings, func(i, j int) bool {
		return severityRank(findings[i].Severity) < severityRank(findings[j].Severity)
	})

	fmt.Fprintf(&sb, "%s (%d)\n", s.paint("1;37", "FINDINGS"), len(findings))
	if len(findings) == 0 && r.Incomplete {
		sb.WriteString("  Scan incomplete. No safety conclusion is available.\n")
	} else if len(findings) == 0 {
		sb.WriteString("  " + s.paint("1;32", "No security findings detected.") + "\n")
	} else {
		for _, f := range findings {
			sev := string(f.Severity)
			if sev == "" {
				sev = "UNKNOWN"
			}
			ruleID := f.RuleID
			if ruleID == "" {
				ruleID = "UNKNOWN_RULE"
			}
			title := f.Title
			line := TerminalText(fmt.Sprintf("  [%s] [%s] %s", sev, ruleID, title))
			sb.WriteString(s.paint(severityStyle(f.Severity), line) + "\n")

			loc := f.Location
			if start := f.Metadata["start_line"]; start != "" {
				loc = f.SourcePath() + ":" + start
				if end := f.Metadata["end_line"]; end != "" && end != start {
					loc += "–" + end
				}
			}
			if loc == "" {
				loc = "-"
			}
			fmt.Fprintf(&sb, "    Location: %s\n", TerminalText(loc))
			if f.Category != "" {
				fmt.Fprintf(&sb, "    Category: %s\n", f.Category)
			}
			desc := f.Description
			if desc == "" {
				desc = "-"
			}
			fmt.Fprintf(&sb, "    Description: %s\n", TerminalText(desc))
			fmt.Fprintf(&sb, "    Evidence: %s\n", TerminalText(f.Evidence))
			if f.BaselineState != "" {
				fmt.Fprintf(&sb, "    Baseline: %s\n", TerminalText(f.BaselineState))
			}
			if e := f.Explanation; e != nil {
				fmt.Fprintf(&sb, "    Basis: %s (+%d points before cap)\n    Evidence confidence: %s. %s\n    Review: %s\n", e.Basis, e.Points, e.Confidence, e.ConfidenceReason, e.Guidance)
			}

			if opts.Verbose {
				if f.ID != "" {
					fmt.Fprintf(&sb, "    Finding ID: %s\n", TerminalText(f.ID))
				}
				if !f.Timestamp.IsZero() {
					fmt.Fprintf(&sb, "    Timestamp: %s\n", formatTimestamp(f.Timestamp))
				}
				writeMetadata(&sb, "    Metadata", f.Metadata)
			}
			sb.WriteString("\n")
		}
	}
	sb.WriteString("\n")

	// Network intercepts (only if any were recorded).
	if len(r.NetworkEvents) > 0 {
		fmt.Fprintf(&sb, "%s (%d)\n", s.paint("1;37", "NETWORK INTERCEPTS"), len(r.NetworkEvents))
		for _, ev := range r.NetworkEvents {
			status := "ALLOWED"
			statusCode := "1;32"
			if ev.Blocked {
				status = "BLOCKED"
				statusCode = "1;31"
			}
			method := ev.Method
			if method == "" {
				method = "REQUEST"
			}
			line := TerminalText(fmt.Sprintf("  [%s] %s %s", status, method, ev.URL))
			sb.WriteString(s.paint(statusCode, line) + "\n")
			host := ev.Host
			if host == "" {
				host = "-"
			}
			fmt.Fprintf(&sb, "    Host: %s\n", TerminalText(host))
			if !ev.Timestamp.IsZero() {
				fmt.Fprintf(&sb, "    Timestamp: %s\n", formatTimestamp(ev.Timestamp))
			}
			if ev.EncodingUsed != "" {
				fmt.Fprintf(&sb, "    Encoding: %s\n", TerminalText(ev.EncodingUsed))
			}
			if len(ev.LeakedCanaries) > 0 {
				fmt.Fprintf(&sb, "    Leaked canaries: %s\n", TerminalText(strings.Join(ev.LeakedCanaries, ", ")))
			} else {
				fmt.Fprintf(&sb, "    Leaked canaries: none\n")
			}
			if ev.BodySnippet != "" {
				fmt.Fprintf(&sb, "    Body snippet: %s\n", TerminalText(ev.BodySnippet))
			}
			if opts.Verbose {
				writeMetadata(&sb, "    Headers", ev.Headers)
			}
			sb.WriteString("\n")
		}
	}

	// Filesystem mutations (only if any were recorded).
	if len(r.FileChanges) > 0 {
		heading := "FILESYSTEM MUTATIONS"
		if r.ReadMonitor != "" {
			heading = "FILESYSTEM ACTIVITY"
		}
		fmt.Fprintf(&sb, "%s (%d)\n", s.paint("1;37", heading), len(r.FileChanges))
		for _, fc := range r.FileChanges {
			changeType := fc.ChangeType
			if changeType == "accessed" {
				changeType = "possible read"
			}
			if changeType == "" {
				changeType = "changed"
			}
			line := TerminalText(fmt.Sprintf("  [%s] %s", changeType, fc.Path))
			if fc.IsPersistence {
				line += " [persistence]"
			}
			if fc.IsCanary {
				line += " [canary]"
			}
			code := "1;33"
			if fc.IsPersistence {
				code = "1;31"
			}
			sb.WriteString(s.paint(code, line) + "\n")
			if !fc.Timestamp.IsZero() {
				fmt.Fprintf(&sb, "    Timestamp: %s\n", formatTimestamp(fc.Timestamp))
			}
			if fc.Detail != "" {
				fmt.Fprintf(&sb, "    Detail: %s\n", TerminalText(fc.Detail))
			}
			sb.WriteString("\n")
		}
	}

	// Chronological forensic timeline.
	timeline := make([]types.TimelineEvent, len(r.Timeline))
	copy(timeline, r.Timeline)
	sort.SliceStable(timeline, func(i, j int) bool {
		return timeline[i].Timestamp.Before(timeline[j].Timestamp)
	})
	fmt.Fprintf(&sb, "%s (%d)\n", s.paint("1;37", "FORENSIC TIMELINE"), len(timeline))
	if len(timeline) == 0 {
		sb.WriteString("  (no events recorded)\n")
	} else {
		for _, ev := range timeline {
			ts := "00:00:00.000"
			if !ev.Timestamp.IsZero() {
				ts = ev.Timestamp.Format("15:04:05.000")
			}
			detail := ev.Detail
			line := TerminalText(fmt.Sprintf("  %s [%s] %s: %s", ts, ev.Source, ev.Action, detail))
			if ev.Severity != "" {
				sb.WriteString(s.paint(severityStyle(ev.Severity), line))
			} else {
				sb.WriteString(line)
			}
			sb.WriteString("\n")
			if opts.Verbose {
				writeMetadata(&sb, "    Metadata", ev.Metadata)
			}
		}
	}

	return writeString(w, sb.String())
}

func writeMetadata(sb *strings.Builder, label string, md map[string]string) {
	if len(md) == 0 {
		return
	}
	keys := make([]string, 0, len(md))
	for k := range md {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(sb, "%s.%s: %s\n", label, TerminalText(k), TerminalText(md[k]))
	}
}
