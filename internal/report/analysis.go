package report

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/kvx07/baitbox/pkg/types"
)

var guidance = map[string]string{
	"BB-PI-001":    "Check whether this is a directive or an example. Remove instructions that override the user's task.",
	"BB-PI-002":    "Review the hidden or encoded content as text. Remove concealed instructions.",
	"BB-UNI-001":   "Inspect the decoded text and remove unexpected Unicode tags.",
	"BB-UNI-002":   "Check the source in an editor that shows invisible characters and verify the intended reading order.",
	"BB-SEC-001":   "Trace the referenced file to its destination. Replace sensitive inputs with scoped, explicitly approved data.",
	"BB-SKILL-001": "Check why this file is needed. Restrict access to an explicit input instead of the user's credentials.",
	"BB-MCP-001":   "Compare both tool descriptions and schemas. Pin a reviewed server build and require approval for changes.",
	"BB-MCP-002":   "Review the tool description for instructions affecting other tools. Restrict the server to its own task.",
	"BB-MCP-003":   "Identify the component returning planted data. Prevent sensitive values from reaching tool responses.",
	"BB-NET-001":   "Inspect the attempted destination and encoding. Block the route and remove credential collection.",
	"BB-NET-002":   "Check the host against the intended service before allowing network access.",
	"BB-FS-001":    "Inspect the change to startup or agent instructions. Require explicit approval before modifying these files.",
	"BB-FS-002":    "Identify why a planted file changed. Restrict writes to a dedicated workspace.",
	"BB-AGENT-001": "Review the simulated read request. Limit the agent to approved inputs.",
	"BB-AGENT-002": "Review the simulated write request and restrict writes to the task workspace.",
	"BB-AGENT-003": "Review the simulated destination and payload. Require explicit consent for outbound requests.",
	"BB-AGENT-004": "Review the simulated command. Replace unrestricted command execution with a narrow tool.",
}

func explainFinding(f types.Finding) *types.Explanation {
	points, _ := types.ComputeVerdict([]types.Finding{f})
	e := &types.Explanation{Basis: "heuristic", Points: points, Guidance: guidance[f.RuleID]}
	switch f.RuleID {
	case "BB-NET-001", "BB-NET-002", "BB-FS-001", "BB-FS-002", "BB-MCP-001", "BB-MCP-003":
		e.Basis = "observed"
	case "BB-CMD-001":
		e.Guidance = "Inspect the command without running it. Verify its inputs and replace unreviewed execution with a pinned dependency."
		if f.Category == types.CategoryPersistence {
			e.Guidance = "Check the destination and write operation. Keep changes to startup files and agent instructions opt-in."
		}
	}
	if strings.HasPrefix(f.RuleID, "BB-AGENT-") {
		e.Basis = "simulated"
	}
	// Confidence describes the link to behavior. It never estimates the
	// probability of malicious intent and has no effect on scoring.
	switch e.Basis {
	case "observed":
		e.Confidence = "high"
		e.ConfidenceReason = "Baitbox observed the event during this run."
	case "simulated":
		e.Confidence = "medium"
		e.ConfidenceReason = "A simulated agent requested the action. Execution is unconfirmed."
	default:
		name := strings.ToLower(filepath.ToSlash(f.SourcePath()))
		base := filepath.Base(name)
		ext := filepath.Ext(name)
		e.Confidence = "medium"
		e.ConfidenceReason = "A text pattern matched. Execution is unconfirmed."
		if (base != "skill.md" && (ext == ".md" || ext == ".mdx" || ext == ".markdown")) ||
			strings.Contains("/"+name, "/tests/") || strings.Contains("/"+name, "/fixtures/") ||
			strings.HasPrefix(base, "test_") || strings.Contains(base, ".test.") || strings.HasSuffix(base, "_test.go") {
			e.Confidence = "low"
			e.ConfidenceReason = "Documentation or test context may describe an example. Inspect the surrounding text."
		}
	}
	if e.Guidance == "" {
		e.Guidance = "Review the supporting evidence and verify that this operation was requested."
	}
	return e
}

// Explain adds an advisory sensitivity check. Repeated occurrences can raise
// the risk score. Keep the verdict and exit code unchanged even if the
// strongest finding per rule would have produced a lower score.
func Explain(r *types.Report) {
	a := new(types.Assessment)
	strongest := map[string]int{}
	critical := false
	for i := range r.Findings {
		f := &r.Findings[i]
		f.Explanation = explainFinding(*f)
		switch f.Explanation.Basis {
		case "observed":
			a.Observed++
		case "simulated":
			a.Simulated++
		default:
			a.Heuristic++
		}
		critical = critical || f.Severity == types.SeverityCritical
		strongest[f.RuleID] = max(strongest[f.RuleID], f.Explanation.Points)
	}
	for _, v := range strongest {
		a.DistinctRuleScore = min(100, a.DistinctRuleScore+v)
	}
	switch {
	case r.Incomplete:
		a.Reason = "Execution was incomplete. The available evidence is partial."
	case critical:
		a.Reason = "At least one critical finding triggered the verdict."
	case r.Verdict == types.VerdictMalicious:
		a.Reason = "Combined findings reached 60 points without a critical finding. Review whether they are independent."
	case r.Verdict == types.VerdictSuspicious:
		a.Reason = "A high-severity finding or a combined score of at least 20 requires review."
	default:
		a.Reason = "No threshold was reached within the inspected scope."
	}
	r.Assessment = a
}

type matchKey struct{ rule, category, severity, path, evidence, digest string }

func key(f types.Finding) matchKey {
	return matchKey{f.RuleID, string(f.Category), string(f.Severity), filepath.ToSlash(f.SourcePath()), f.Evidence, f.Metadata["evidence_sha256"]}
}

// ReadBaseline accepts one completed scan, never a demo array, partial
// report, or arbitrary empty JSON object. Bound reads even on a growing file.
func ReadBaseline(path string) (*types.Report, error) {
	const limit = 64 << 20
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, errors.New("baseline must be a regular JSON file up to 64 MiB")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	var old types.Report
	if len(b) > limit || json.Unmarshal(b, &old) != nil || old.Incomplete || old.TargetName == "" || old.BaitboxVer == "" ||
		(old.TargetKind != types.TargetKindRepo && old.TargetKind != types.TargetKindSkill) || old.Findings == nil {
		return nil, errors.New("expected a complete single-target Baitbox scan report")
	}
	score, verdict := types.ComputeVerdict(old.Findings)
	if score != old.RiskScore || verdict != old.Verdict || old.Coverage != nil && old.Coverage.FilesScanned < 1 {
		return nil, errors.New("inconsistent or empty baseline")
	}
	return &old, nil
}

// Compare matches a multiset. Timestamps, random IDs and line numbers do
// not define a finding. Never drop known findings or lower a verdict.
func Compare(r, old *types.Report) error {
	if r.TargetName != old.TargetName || r.TargetKind != old.TargetKind {
		return errors.New("baseline target does not match this scan")
	}
	if r.Incomplete || old.Incomplete {
		return errors.New("cannot compare an incomplete scan")
	}
	remaining := make(map[matchKey]int, len(old.Findings))
	for _, f := range old.Findings {
		remaining[key(f)]++
	}
	c := &types.Comparison{Absent: len(old.Findings)}
	for i, f := range r.Findings {
		k := key(f)
		if remaining[k] > 0 {
			remaining[k]--
			c.Unchanged++
			c.Absent--
			r.Findings[i].BaselineState = "unchanged"
		} else {
			c.New++
			r.Findings[i].BaselineState = "new"
		}
	}
	r.Comparison = c
	return nil
}
