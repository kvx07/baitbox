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
