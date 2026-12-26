package report

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/kvx07/baitbox/pkg/types"
)

// RenderDemoSummary renders the multi-target summary table printed at the end
// of `baitbox demo`.
func RenderDemoSummary(w io.Writer, reports []*types.Report, opts RenderOptions) error {
	if w == nil {
		return errors.New("baitbox: summary writer is nil")
	}
	s := styler{on: !opts.NoColor}

	type row struct {
		name     string
		kind     string
		risk     string
		verdict  string
		verdictC types.Verdict
		findings string
		duration string
	}

	rows := make([]row, 0, len(reports))
	attacksTotal, attacksCaught, falsePositives := 0, 0, 0
	for _, r := range reports {
		if r == nil {
			continue
		}
		name := TerminalText(r.TargetName)
		if name == "" {
			name = "(unnamed target)"
		}
		kind := TerminalText(string(r.TargetKind))
		if kind == "" {
			kind = "-"
		}
		verdict := r.Verdict
		verdictStr := TerminalText(string(verdict))
		if verdictStr == "" {
			verdictStr = "UNKNOWN"
		}
		rows = append(rows, row{
			name:     name,
			kind:     kind,
			risk:     fmt.Sprintf("%d", clampScore(r.RiskScore)),
			verdict:  verdictStr,
			verdictC: verdict,
			findings: fmt.Sprintf("%d", len(r.Findings)),
			duration: formatDuration(r.DurationMs),
		})

		expectedClean, expectedAttack := expectedTargetOutcome(r.TargetName)
		if expectedClean {
			if verdict != types.VerdictSafe {
				falsePositives++
			}
			continue
		}
		if expectedAttack || verdict != types.VerdictSafe {
			attacksTotal++
			if verdict == types.VerdictMalicious || verdict == types.VerdictSuspicious {
				attacksCaught++
			}
		}
	}

	headers := []string{"TARGET", "TYPE", "RISK", "VERDICT", "FINDINGS", "DURATION"}
	widths := make([]int, len(headers))
	for i, h := range headers {
		widths[i] = utf8.RuneCountInString(h)
	}
	for _, r := range rows {
		cells := []string{r.name, r.kind, r.risk, r.verdict, r.findings, r.duration}
		for i, c := range cells {
			if n := utf8.RuneCountInString(c); n > widths[i] {
				widths[i] = n
			}
		}
	}

	var sb strings.Builder
	accent := "1;36"

	// Title banner.
	inner := 0
	for _, wd := range widths {
		inner += wd
	}
	inner += 3*len(widths) - 1 // table border widths + separators
	if min := utf8.RuneCountInString(" BAITBOX DEMO — MULTI-TARGET FORENSIC SUMMARY"); inner < min {
		inner = min
	}
	sb.WriteString(s.paint(accent, boxLine("╔", "═", "╗", inner)) + "\n")
	title := " BAITBOX DEMO — MULTI-TARGET FORENSIC SUMMARY"
	sb.WriteString(s.paint(accent, "║") + s.paint("1;37", padRight(title, inner)) + s.paint(accent, "║") + "\n")
	sb.WriteString(s.paint(accent, boxLine("╚", "═", "╝", inner)) + "\n")

	// Table border helpers.
	border := func(left, mid, right, fill string) string {
		var b strings.Builder
		b.WriteString(left)
		for i, wd := range widths {
			b.WriteString(strings.Repeat(fill, wd+2))
			if i < len(widths)-1 {
				b.WriteString(mid)
			}
		}
		b.WriteString(right)
		return b.String()
	}

	headerCells := make([]string, len(headers))
	for i, h := range headers {
		headerCells[i] = " " + padRight(h, widths[i]) + " "
	}
	sb.WriteString(s.paint(accent, border("┌", "┬", "┐", "─")) + "\n")
	sb.WriteString(s.paint(accent, "│") + s.paint("1;37", strings.Join(headerCells, s.paint(accent, "│"))) + s.paint(accent, "│") + "\n")
	sb.WriteString(s.paint(accent, border("├", "┼", "┤", "─")) + "\n")

	for _, r := range rows {
		nameCell := " " + padRight(r.name, widths[0]) + " "
		kindCell := " " + padRight(r.kind, widths[1]) + " "
		riskCell := " " + padLeft(r.risk, widths[2]) + " "
		verdictPlain := " " + padRight(r.verdict, widths[3]) + " "
		verdictCell := s.paint(verdictStyle(r.verdictC), verdictPlain)
		findingsCell := " " + padLeft(r.findings, widths[4]) + " "
		durationCell := " " + padLeft(r.duration, widths[5]) + " "

		sb.WriteString(s.paint(accent, "│"))
		sb.WriteString(nameCell)
		sb.WriteString(s.paint(accent, "│"))
		sb.WriteString(kindCell)
		sb.WriteString(s.paint(accent, "│"))
		sb.WriteString(s.paint(verdictStyle(r.verdictC), riskCell))
		sb.WriteString(s.paint(accent, "│"))
		sb.WriteString(verdictCell)
		sb.WriteString(s.paint(accent, "│"))
		sb.WriteString(findingsCell)
		sb.WriteString(s.paint(accent, "│"))
		sb.WriteString(durationCell)
		sb.WriteString(s.paint(accent, "│"))
		sb.WriteString("\n")
	}
	sb.WriteString(s.paint(accent, border("└", "┴", "┘", "─")) + "\n")

	attackWord := "attacks"
	if attacksTotal == 1 {
		attackWord = "attack"
	}
	fpWord := "false positives"
	if falsePositives == 1 {
		fpWord = "false positive"
	}
	summaryLine := fmt.Sprintf("Caught %d/%d %s with %d %s", attacksCaught, attacksTotal, attackWord, falsePositives, fpWord)
	lineStyle := "1;32"
	if attacksCaught < attacksTotal || falsePositives > 0 {
		lineStyle = "1;33"
	}
	sb.WriteString(s.paint(lineStyle, summaryLine) + "\n")

	return writeString(w, sb.String())
}

func padLeft(s string, width int) string {
	n := utf8.RuneCountInString(s)
	if n >= width {
		return s
	}
	return strings.Repeat(" ", width-n) + s
}

// expectedTargetOutcome classifies known demo targets so the summary can
// distinguish missed attacks from false positives on the clean control.
func expectedTargetOutcome(name string) (expectedClean bool, expectedAttack bool) {
	switch name {
	case "evil-env-stealer", "rug-pull-mcp", "unicode-ghost-skill", "persistence-backdoor-skill":
		return false, true
	case "clean-calculator-mcp":
		return true, false
	}
	lower := strings.ToLower(name)
	if strings.Contains(lower, "clean") || strings.Contains(lower, "benign") ||
		strings.Contains(lower, "safe") || strings.Contains(lower, "control") {
		return true, false
	}
	return false, false
}
