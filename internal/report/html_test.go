package report

import (
	"bytes"
	"errors"
	"regexp"
	"strings"
	"testing"

	"github.com/kvx07/baitbox/pkg/types"
)

func TestHTMLIsOfflineAndUntrustedContentIsText(t *testing.T) {
	const markup = "</summary><script>evil()</script><img onerror=x>\u202e"
	r := sampleReport()
	r.TargetName = markup
	r.Findings[1].Title = markup
	r.Findings[1].Location = "https://name:private-user@fake.invalid/path?token=private-query"
	r.NetworkEvents[0].URL = r.Findings[1].Location
	r.NetworkEvents[0].BodySnippet = "private-body"
	r.NetworkEvents[0].Headers["Authorization"] = "private-header"
	r.TargetCommand = "private-command"
	r.Timeline = []types.TimelineEvent{{Source: "proxy", Action: "HTTP_REQUEST", Detail: "private-detail"}}
	r.Findings[1].Evidence = "private-evidence"
	var buf bytes.Buffer
	if err := Render(&buf, r, FormatHTML, RenderOptions{Verbose: true}); err != nil {
		t.Fatal(err)
	}
	html := buf.String()
	for _, needle := range []string{"&lt;script&gt;evil()", "fake.invalid", "default-src 'none'", "Offline report", "Event timeline", "BAITBOX OFFLINE REPORT"} {
		if !strings.Contains(html, needle) {
			t.Errorf("HTML missing %q", needle)
		}
	}
	for _, forbidden := range []string{"private-", "user@", "<script>evil", "\u202e", "<img ", "innerHTML", "<link ", "ZgotmplZ", "<iframe"} {
		if strings.Contains(html, forbidden) {
			t.Errorf("HTML leaked %q", forbidden)
		}
	}
	m := regexp.MustCompile("script-src 'nonce-([A-Z2-7]+)'").FindStringSubmatch(html)
	if len(m) != 2 || strings.Count(html, "nonce=\""+m[1]+"\"") != 2 || strings.Count(html, "<script") != 1 {
		t.Error("CSP nonce does not cover script and stylesheet")
	}
	if r.Assessment != nil || r.Findings[0].ID != "f-info" || r.Findings[0].Explanation != nil {
		t.Error("HTML changed the source report")
	}
}

func TestHTMLBoundsAndPartialResults(t *testing.T) {
	r := &types.Report{TargetName: "fixture", TargetKind: types.TargetKindSkill, Incomplete: true, Coverage: &types.Coverage{FilesScanned: 1}, Findings: []types.Finding{
		{RuleID: "BB-PI-001", Severity: types.SeverityHigh, Evidence: "evidence-sample" + strings.Repeat("物", 500) + "tail-text", Location: "file.md:3", Metadata: map[string]string{"start_line": "3", "end_line": "4"}},
	}}
	for i := 0; i < 400; i++ {
		r.Timeline = append(r.Timeline, types.TimelineEvent{Action: "SCAN_FILE", Detail: "file.md"})
	}
	for _, verbose := range []bool{true, false} {
		var buf bytes.Buffer
		if err := RenderHTML(&buf, []*types.Report{r}, RenderOptions{Verbose: verbose}); err != nil {
			t.Fatal(err)
		}
		html := buf.String()
		if strings.Contains(html, "evidence-sample") != verbose || strings.Contains(html, "tail-text") || !strings.Contains(html, "file.md:3–4") || !strings.Contains(html, "INCOMPLETE") || !strings.Contains(html, "150 events omitted") || strings.Count(html, "<li>") != 251 {
			t.Errorf("unexpected projection verbose=%t", verbose)
		}
	}
	if RenderHTML(nil, []*types.Report{r}, RenderOptions{}) == nil || RenderHTML(&bytes.Buffer{}, nil, RenderOptions{}) == nil || RenderHTML(&bytes.Buffer{}, []*types.Report{nil}, RenderOptions{}) == nil {
		t.Error("accepted nil input")
	}
	failure := errors.New("write failed")
	if !errors.Is(RenderHTML(brokenHTMLWriter{failure}, []*types.Report{r}, RenderOptions{}), failure) {
		t.Error("lost writer error")
	}
}

type brokenHTMLWriter struct{ failure error }

func (w brokenHTMLWriter) Write([]byte) (int, error) { return 0, w.failure }
