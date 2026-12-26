package report

import (
	"testing"

	"github.com/kvx07/baitbox/pkg/types"
)

func TestCompareOccurrenceCounts(t *testing.T) {
	a := types.Finding{RuleID: "BB-PI-001", Severity: types.SeverityHigh, Evidence: "example", Location: "doc.md:1", Metadata: map[string]string{"start_line": "1"}}
	old := types.Report{TargetName: "test", Findings: []types.Finding{a}}
	a.Location = "doc.md:5"
	a.Metadata = map[string]string{"start_line": "5"}
	r := types.Report{TargetName: "test", Findings: []types.Finding{a, a}, Verdict: types.VerdictMalicious, RiskScore: 60}
	if err := Compare(&r, &old); err != nil {
		t.Fatal(err)
	}
	Explain(&r)
	if r.Comparison.Unchanged != 1 || r.Comparison.New != 1 || r.Comparison.Absent != 0 || r.Assessment.DistinctRuleScore != 30 || r.RiskScore != 60 || r.Verdict != types.VerdictMalicious {
		t.Fatal(r)
	}
	old.Incomplete = true
	if Compare(&r, &old) == nil {
		t.Fatal("accepted partial baseline")
	}
	old.Incomplete = false
	old.TargetName = "not-test"
	if Compare(&r, &old) == nil {
		t.Fatal("accepted unrelated target")
	}
}

func TestEvidenceConfidenceCannotOverrideRisk(t *testing.T) {
	for _, tc := range []struct{ rule, location, basis, confidence string }{
		{"BB-NET-001", "proxy", "observed", "high"},
		{"BB-FS-002", "home/.env", "observed", "high"},
		{"BB-AGENT-001", "simulated", "simulated", "medium"},
		{"BB-PI-001", "SKILL.md", "heuristic", "medium"},
		{"BB-PI-001", "doc/README.md:33", "heuristic", "low"},
		{"BB-CMD-001", "tests/example.sh", "heuristic", "low"},
	} {
		f := types.Finding{RuleID: tc.rule, Location: tc.location, Severity: types.SeverityCritical, Metadata: map[string]string{"start_line": "33"}}
		r := types.Report{Findings: []types.Finding{f}, RiskScore: 50, Verdict: types.VerdictMalicious}
		Explain(&r)
		e := r.Findings[0].Explanation
		if e.Confidence != tc.confidence || e.Basis != tc.basis || e.ConfidenceReason == "" || r.RiskScore != 50 || r.Verdict != types.VerdictMalicious {
			t.Fatalf("%s: %+v", tc.rule, e)
		}
	}
}

func TestComparisonDistinguishesTruncatedEvidence(t *testing.T) {
	f := types.Finding{RuleID: "BB-PI-001", Location: "SKILL.md", Evidence: "begin … end", Metadata: map[string]string{"evidence_sha256": "first"}}
	old := types.Report{TargetName: "fixture", Findings: []types.Finding{f}}
	f.Metadata = map[string]string{"evidence_sha256": "second"}
	current := types.Report{TargetName: "fixture", Findings: []types.Finding{f}}
	if err := Compare(&current, &old); err != nil || current.Comparison.New != 1 || current.Comparison.Absent != 1 {
		t.Fatalf("wrong comparison: %+v, %v", current.Comparison, err)
	}
}
