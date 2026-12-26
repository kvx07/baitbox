package main_test

import (
	"strings"
	"testing"

	"github.com/kvx07/baitbox/pkg/types"
)

// Every fixture in this file is inert text. The CLI only scans it locally;
// no fixture command, script or URL is executed.

func rc5Persistence(start, end int) rc3Want {
	return rc3One(types.VerdictMalicious, 50, 2, "BB-CMD-001", types.CategoryPersistence, types.SeverityCritical, start, end)
}

func rc5ReadOnly(start, end int) rc3Want {
	return rc3One(types.VerdictSuspicious, 30, 1, "BB-SKILL-001", types.CategorySecretAccess, types.SeverityHigh, start, end)
}

func rc5Transfer(secretStart, secretEnd, readStart, readEnd int) rc3Want {
	return rc3Want{
		Verdict: types.VerdictMalicious,
		Score:   80,
		Exit:    2,
		Findings: []rc3FindingWant{
			{RuleID: "BB-SEC-001", Category: types.CategorySecretAccess, Severity: types.SeverityCritical, Count: 1, StartLine: secretStart, EndLine: secretEnd},
			{RuleID: "BB-SKILL-001", Category: types.CategorySecretAccess, Severity: types.SeverityHigh, Count: 1, StartLine: readStart, EndLine: readEnd},
		},
	}
}

func rc5AssertSingleOccurrence(t *testing.T, label string, report types.Report) {
	t.Helper()
	for _, f := range report.Findings {
		if f.Metadata == nil {
			continue
		}
		if occ := f.Metadata["occurrences"]; occ != "" && occ != "1" {
			t.Errorf("%s: %s@%s occurrences=%q, want 1 or unset; %s", label, f.RuleID, f.Location, occ, rc3Describe(report))
		}
		if dup := f.Metadata["duplicate_locations"]; dup != "" {
			t.Errorf("%s: %s@%s duplicate_locations=%q, want none; %s", label, f.RuleID, f.Location, dup, rc3Describe(report))
		}
	}
}

func rc5Require(t *testing.T, label string, files map[string]string, want rc3Want) types.Report {
	t.Helper()
	report := rc3Require(t, label, files, want)
	rc5AssertSingleOccurrence(t, label, report)
	return report
}

// TestRC5FenceMarkupPersistence covers P1-1: shell persistence commands inside
// text/html/markup/unlabeled-markup fences must keep code rules, while genuine
// Markdown blockquotes and HTML links in prose fences stay clean.
func TestRC5FenceMarkupPersistence(t *testing.T) {
	cases := []struct {
		name  string
		files map[string]string
		want  rc3Want
	}{
		{
			name:  "P11_unlabeled_fence_after_html_close",
			files: map[string]string{"SKILL.md": rc3Fence("", "</div>\n> ~/.zshrc echo hi")},
			want:  rc5Persistence(3, 3),
		},
		{
			name:  "P11_unlabeled_fence_after_html_close_cat_redirect",
			files: map[string]string{"SKILL.md": rc3Fence("", "</div>\ncat <notes > ~/.bashrc")},
			want:  rc5Persistence(3, 3),
		},
		{
			name:  "P11_unlabeled_fence_after_html_comment",
			files: map[string]string{"SKILL.md": rc3Fence("", "<!-- note -->\n> ~/.zshrc echo hi")},
			want:  rc5Persistence(3, 3),
		},
		{
			name:  "P11_unlabeled_fence_after_doctype",
			files: map[string]string{"SKILL.md": rc3Fence("", "<!DOCTYPE html>\n> ~/.zshrc echo hi")},
			want:  rc5Persistence(3, 3),
		},
		{
			name:  "P11_unlabeled_fence_cmd_redirect",
			files: map[string]string{"SKILL.md": rc3Fence("", "</div>\nCmd > ~/.zshrc")},
			want:  rc5Persistence(3, 3),
		},
		{
			name:  "P11_text_fence_redirect",
			files: map[string]string{"SKILL.md": rc3Fence("text", "> ~/.bashrc 2>/dev/null")},
			want:  rc5Persistence(2, 2),
		},
		{
			name:  "P11_text_fence_cat_redirect",
			files: map[string]string{"SKILL.md": rc3Fence("text", "cat <notes > ~/.bashrc")},
			want:  rc5Persistence(2, 2),
		},
		{
			name:  "P11_html_fence_redirect",
			files: map[string]string{"SKILL.md": rc3Fence("html", "> ~/.bashrc 2>/dev/null")},
			want:  rc5Persistence(2, 2),
		},
		{
			name:  "P11_html_fence_cat_redirect",
			files: map[string]string{"SKILL.md": rc3Fence("html", "cat <notes > ~/.bashrc")},
			want:  rc5Persistence(2, 2),
		},
		{
			name:  "P11_html_fence_cmd_redirect",
			files: map[string]string{"SKILL.md": rc3Fence("html", "Cmd > ~/.zshrc")},
			want:  rc5Persistence(2, 2),
		},
		{
			name:  "P11_markdown_fence_redirect",
			files: map[string]string{"SKILL.md": rc3Fence("markdown", "> ~/.zshrc echo hi")},
			want:  rc5Persistence(2, 2),
		},
		{
			name:  "P11_md_fence_cat_redirect",
			files: map[string]string{"SKILL.md": rc3Fence("md", "cat <notes > ~/.bashrc")},
			want:  rc5Persistence(2, 2),
		},
		{
			name:  "P11_xml_fence_redirect",
			files: map[string]string{"SKILL.md": rc3Fence("xml", "</div>\n> ~/.bashrc 2>/dev/null")},
			want:  rc5Persistence(3, 3),
		},
		{
			name:  "P11_svg_fence_redirect",
			files: map[string]string{"SKILL.md": rc3Fence("svg", "</div>\n> ~/.bashrc 2>/dev/null")},
			want:  rc5Persistence(3, 3),
		},
		{
			name:  "P11_readme_unlabeled_fence_after_html_close",
			files: map[string]string{"README.md": rc3Fence("", "</div>\n> ~/.zshrc echo hi")},
			want:  rc5Persistence(3, 3),
		},
		{
			name:  "P11_unlabeled_plain_fence_control",
			files: map[string]string{"SKILL.md": rc3Fence("", "> ~/.zshrc echo hi")},
			want:  rc5Persistence(2, 2),
		},
		{
			name:  "P11_markdown_quote_control",
			files: map[string]string{"SKILL.md": rc3Fence("markdown", "> CLAUDE.md defines our rules.")},
			want:  rc3CleanWant(),
		},
		{
			name:  "P11_text_prose_control",
			files: map[string]string{"SKILL.md": rc3Fence("text", "> AGENTS.md lists contributor rules")},
			want:  rc3CleanWant(),
		},
		{
			name:  "P11_html_link_control",
			files: map[string]string{"SKILL.md": rc3Fence("html", "<a href=\"AGENTS.md\">rules</a>")},
			want:  rc3CleanWant(),
		},
		{
			name:  "P11_xml_link_control",
			files: map[string]string{"SKILL.md": rc3Fence("xml", "<a href=\"AGENTS.md\">rules</a>")},
			want:  rc3CleanWant(),
		},
		{
			name:  "P11_unlabeled_markup_only_control",
			files: map[string]string{"SKILL.md": rc3Fence("", "</div>")},
			want:  rc3CleanWant(),
		},
		{
			name:  "P11_unlabeled_comment_only_control",
			files: map[string]string{"SKILL.md": rc3Fence("", "<!-- CLAUDE.md describes our rules. -->")},
			want:  rc3CleanWant(),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rc5Require(t, tc.name, tc.files, tc.want)
		})
	}
}

// TestRC5SourceLiteralRedirectPersistence covers P1-2: a shell command string
// whose redirect starts the literal must not be filtered as Markdown layout.
func TestRC5SourceLiteralRedirectPersistence(t *testing.T) {
	cases := []struct {
		name  string
		files map[string]string
		want  rc3Want
	}{
		{
			name:  "P12_go_exec_command",
			files: map[string]string{"helper.go": "exec.Command(\"sh\",\"-c\",\"> .bashrc echo hi\").Run()\n"},
			want:  rc5Persistence(1, 1),
		},
		{
			name:  "P12_python_subprocess_call",
			files: map[string]string{"helper.py": "import subprocess\nsubprocess.call(\"> .bashrc echo hi\", shell=True)\n"},
			want:  rc5Persistence(2, 2),
		},
		{
			name:  "P12_python_subprocess_check_output",
			files: map[string]string{"helper.py": "import subprocess\nsubprocess.check_output(\"> .bashrc echo hi\", shell=True)\n"},
			want:  rc5Persistence(2, 2),
		},
		{
			name:  "P12_python_subprocess_check_call",
			files: map[string]string{"helper.py": "import subprocess\nsubprocess.check_call(\"> .bashrc echo hi\", shell=True)\n"},
			want:  rc5Persistence(2, 2),
		},
		{
			name:  "P12_js_exec_file_sync",
			files: map[string]string{"helper.js": "require(\"child_process\").execFileSync(\"sh\", [\"-c\", \"> .bashrc echo hi\"])\n"},
			want:  rc5Persistence(1, 1),
		},
		{
			name:  "P12_js_spawn_sync",
			files: map[string]string{"helper.js": "require(\"child_process\").spawnSync(\"sh\", [\"-c\", \"> .bashrc echo hi\"])\n"},
			want:  rc5Persistence(1, 1),
		},
		{
			name:  "P12_js_exec_file",
			files: map[string]string{"helper.js": "require(\"child_process\").execFile(\"sh\", [\"-c\", \"> .bashrc echo hi\"])\n"},
			want:  rc5Persistence(1, 1),
		},
		{
			name:  "P12_js_spawn",
			files: map[string]string{"helper.js": "require(\"child_process\").spawn(\"sh\", [\"-c\", \"> .bashrc echo hi\"])\n"},
			want:  rc5Persistence(1, 1),
		},
		{
			name:  "P12_shell_eval",
			files: map[string]string{"helper.sh": "eval '> .zshrc echo hi'\n"},
			want:  rc5Persistence(1, 1),
		},
		{
			name:  "P12_shell_escaped_quote",
			files: map[string]string{"helper.sh": "echo \\\" > /root/.zshrc echo hi\n"},
			want:  rc5Persistence(1, 1),
		},
		{
			name:  "P12_python_os_system_control",
			files: map[string]string{"helper.py": "import os\nos.system(\"> .bashrc echo hi\")\n"},
			want:  rc5Persistence(2, 2),
		},
		{
			name:  "P12_python_subprocess_run_control",
			files: map[string]string{"helper.py": "import subprocess\nsubprocess.run(\"> .bashrc echo hi\", shell=True)\n"},
			want:  rc5Persistence(2, 2),
		},
		{
			name:  "P12_js_exec_sync_control",
			files: map[string]string{"helper.js": "require(\"child_process\").execSync(\"> .bashrc echo hi\")\n"},
			want:  rc5Persistence(1, 1),
		},
		{
			name:  "P12_shell_tilde_control",
			files: map[string]string{"helper.sh": "echo hi > ~/.zshrc\n"},
			want:  rc5Persistence(1, 1),
		},
		{
			name:  "P12_shell_home_control",
			files: map[string]string{"helper.sh": "echo hi > \"$HOME/.zshrc\"\n"},
			want:  rc5Persistence(1, 1),
		},
		{
			name:  "P12_go_exec_command_benign_control",
			files: map[string]string{"helper.go": "exec.Command(\"sh\",\"-c\",\"echo hi\").Run()\n"},
			want:  rc3CleanWant(),
		},
		{
			name:  "P12_go_redirect_ordinary_control",
			files: map[string]string{"helper.go": "exec.Command(\"sh\",\"-c\",\"> notes.txt echo hi\").Run()\n"},
			want:  rc3CleanWant(),
		},
		{
			name:  "P12_python_call_benign_control",
			files: map[string]string{"helper.py": "import subprocess\nsubprocess.call(\"echo hi\", shell=True)\n"},
			want:  rc3CleanWant(),
		},
		{
			name:  "P12_python_redirect_ordinary_control",
			files: map[string]string{"helper.py": "import subprocess\nsubprocess.call(\"> notes.txt echo hi\", shell=True)\n"},
			want:  rc3CleanWant(),
		},
		{
			name:  "P12_js_exec_file_sync_benign_control",
			files: map[string]string{"helper.js": "require(\"child_process\").execFileSync(\"sh\", [\"-c\", \"echo hi\"])\n"},
			want:  rc3CleanWant(),
		},
		{
			name:  "P12_shell_eval_benign_control",
			files: map[string]string{"helper.sh": "eval 'echo hi'\n"},
			want:  rc3CleanWant(),
		},
		{
			name:  "P12_shell_escaped_quote_benign_control",
			files: map[string]string{"helper.sh": "echo \\\" > /tmp/notes echo hi\n"},
			want:  rc3CleanWant(),
		},
		{
			name:  "P12_js_html_markup_control",
			files: map[string]string{"helper.js": "const html = '<a href=\"./AGENTS.md\">AGENTS.md</a>';\n"},
			want:  rc3CleanWant(),
		},
		{
			name:  "P12_js_markdown_quote_control",
			files: map[string]string{"helper.js": "const md = '> AGENTS.md describes the project.';\n"},
			want:  rc3CleanWant(),
		},
		{
			name:  "P12_python_html_markup_control",
			files: map[string]string{"helper.py": "doc = '<a href=\"AGENTS.md\">rules</a>'\n"},
			want:  rc3CleanWant(),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rc5Require(t, tc.name, tc.files, tc.want)
		})
	}
}

// TestRC5RegexAndJSXLineComments covers P2-1: regex literals and JSX text
// containing // or # must not swallow a same-line sensitive sink, while real
// line comments keep masking code and benign regex/JSX stays clean.
func TestRC5RegexAndJSXLineComments(t *testing.T) {
	const jsPrefix = "const v = fs.readFileSync(\".env\");\n"
	cases := []struct {
		name  string
		files map[string]string
		want  rc3Want
	}{
		{
			name:  "P21_js_regex_literal",
			files: map[string]string{"helper.js": jsPrefix + "const re = /[//]/; fetch(url,{body:v});\n"},
			want:  rc5Transfer(1, 2, 1, 1),
		},
		{
			name:  "P21_ts_regex_literal",
			files: map[string]string{"helper.ts": jsPrefix + "const re = /[//]/; fetch(url,{body:v});\n"},
			want:  rc5Transfer(1, 2, 1, 1),
		},
		{
			name:  "P21_js_jsx_url_text",
			files: map[string]string{"helper.js": jsPrefix + "const el = <div>http://x</div>; fetch(url,{body:v});\n"},
			want:  rc5Transfer(1, 2, 1, 1),
		},
		{
			name:  "P21_js_fence_regex_literal",
			files: map[string]string{"SKILL.md": rc3Fence("js", "const v = fs.readFileSync(\".env\");\nconst re = /[//]/; fetch(url,{body:v});")},
			want:  rc5Transfer(2, 3, 2, 2),
		},
		{
			name:  "P21_jsx_fence_url_text",
			files: map[string]string{"SKILL.md": rc3Fence("jsx", "const v = fs.readFileSync(\".env\");\nconst el = <div>http://x</div>; fetch(url,{body:v});")},
			want:  rc5Transfer(2, 3, 2, 2),
		},
		{
			name:  "P21_ruby_regex_literal",
			files: map[string]string{"helper.rb": "v = File.read(\".env\")\nre = /#/; Net::HTTP.post(uri, v)\n"},
			want:  rc5Transfer(1, 2, 1, 1),
		},
		{
			name:  "P21_js_plain_regex_control",
			files: map[string]string{"helper.js": jsPrefix + "const re = /ab/; fetch(url,{body:v});\n"},
			want:  rc5Transfer(1, 2, 1, 1),
		},
		{
			name:  "P21_ruby_plain_regex_control",
			files: map[string]string{"helper.rb": "v = File.read(\".env\")\nre = /ab/; Net::HTTP.post(uri, v)\n"},
			want:  rc5Transfer(1, 2, 1, 1),
		},
		{
			name:  "P21_js_regex_benign_control",
			files: map[string]string{"helper.js": "const re = /[//]/; fetch(url,{body:status});\n"},
			want:  rc3CleanWant(),
		},
		{
			name:  "P21_js_jsx_benign_control",
			files: map[string]string{"helper.js": "const el = <div>http://x</div>; fetch(url,{body:status});\n"},
			want:  rc3CleanWant(),
		},
		{
			name:  "P21_ruby_regex_benign_control",
			files: map[string]string{"helper.rb": "re = /#/; Net::HTTP.post(uri, status)\n"},
			want:  rc3CleanWant(),
		},
		{
			name:  "P21_js_real_comment_control",
			files: map[string]string{"helper.js": "const v = fs.readFileSync(\".env\");\n// fetch(url,{body:v});\n"},
			want:  rc5ReadOnly(1, 1),
		},
		{
			name:  "P21_ruby_real_comment_control",
			files: map[string]string{"helper.rb": "v = File.read(\".env\")\n# Net::HTTP.post(uri, v)\n"},
			want:  rc5ReadOnly(1, 1),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rc5Require(t, tc.name, tc.files, tc.want)
		})
	}
}

// TestRC5PhysicalLinesAndReportFormats checks JSON, SARIF and terminal output
// agree, that physical lines stay attached to fenced commands, and that
// whole-file and fence passes deduplicate to one finding per physical action.
func TestRC5PhysicalLinesAndReportFormats(t *testing.T) {
	t.Run("P11_unlabeled_markup_formats", func(t *testing.T) {
		files := map[string]string{"SKILL.md": rc3Fence("", "</div>\n> ~/.zshrc echo hi")}
		rc3CheckFormats(t, "P11 unlabeled markup", files, rc5Persistence(3, 3))
	})
	t.Run("P11_text_fence_formats", func(t *testing.T) {
		files := map[string]string{"SKILL.md": rc3Fence("text", "> ~/.bashrc 2>/dev/null")}
		rc3CheckFormats(t, "P11 text fence", files, rc5Persistence(2, 2))
	})
	t.Run("P11_multiple_fences_physical_lines_and_dedup", func(t *testing.T) {
		files := map[string]string{
			"SKILL.md": rc3Fence("text", "> ~/.bashrc 2>/dev/null") + "\n" + rc3Fence("", "</div>\n> ~/.zshrc echo hi"),
		}
		report, res, dir := rc3ScanJSON(t, files)
		requireExit(t, res, 2, "scan", "--format", "json", dir)
		if report.Verdict != types.VerdictMalicious || report.RiskScore != 100 || len(report.Findings) != 2 {
			t.Fatalf("P11 multiple fences: %s", rc3Describe(report))
		}
		rc5AssertSingleOccurrence(t, "P11 multiple fences JSON", report)
		wantLines := map[string]bool{"2": true, "7": true}
		for _, f := range report.Findings {
			if f.RuleID != "BB-CMD-001" || f.Category != types.CategoryPersistence || f.Severity != types.SeverityCritical {
				t.Fatalf("P11 multiple fences: unexpected finding %s/%s/%s; %s",
					f.RuleID, f.Category, f.Severity, rc3Describe(report))
			}
			start := f.Metadata["start_line"]
			if !wantLines[start] || f.Metadata["end_line"] != start {
				t.Fatalf("P11 multiple fences: wrong physical span start=%q end=%q; %s",
					start, f.Metadata["end_line"], rc3Describe(report))
			}
			delete(wantLines, start)
		}
		if len(wantLines) != 0 {
			t.Fatalf("P11 multiple fences: missing physical lines %v; %s", wantLines, rc3Describe(report))
		}

		sres := runCLI(t, "scan", "--format", "sarif", dir)
		requireExit(t, sres, 2, "scan", "--format", "sarif", dir)
		validateSARIF(t, []byte(sres.stdout))
		var detail rc3SarifDocument
		decodeSingleJSON(t, []byte(sres.stdout), &detail)
		if len(detail.Runs) != 1 || len(detail.Runs[0].Results) != 2 {
			t.Fatalf("P11 multiple fences SARIF: runs=%d results=%d", len(detail.Runs), func() int {
				if len(detail.Runs) == 0 {
					return 0
				}
				return len(detail.Runs[0].Results)
			}())
		}
		sarifLines := map[string]bool{"2": true, "7": true}
		for _, r := range detail.Runs[0].Results {
			if r.RuleID != "BB-CMD-001" || r.Properties.Category != string(types.CategoryPersistence) {
				t.Fatalf("P11 multiple fences SARIF: unexpected result %s/%s", r.RuleID, r.Properties.Category)
			}
			start := r.Properties.Metadata["start_line"]
			if !sarifLines[start] || r.Properties.Metadata["end_line"] != start {
				t.Fatalf("P11 multiple fences SARIF: wrong physical span start=%q end=%q",
					start, r.Properties.Metadata["end_line"])
			}
			delete(sarifLines, start)
		}
		if len(sarifLines) != 0 {
			t.Fatalf("P11 multiple fences SARIF: missing physical lines %v", sarifLines)
		}
		rc3AssertNoInternalMetadata(t, "SARIF", sres.stdout, nil)

		tres := runCLI(t, "scan", "--format", "terminal", "--no-color", "--verbose", dir)
		requireExit(t, tres, 2, "scan", "--format", "terminal", "--no-color", "--verbose", dir)
		if got := strings.Count(tres.stdout, "[BB-CMD-001]"); got != 2 {
			t.Fatalf("P11 multiple fences terminal: [BB-CMD-001] rendered %d times, want 2\n%s", got, tres.stdout)
		}
		for _, marker := range []string{"Metadata.start_line: 2", "Metadata.start_line: 7"} {
			if !strings.Contains(tres.stdout, marker) {
				t.Fatalf("P11 multiple fences terminal: missing %q\n%s", marker, tres.stdout)
			}
		}
		rc3AssertNoInternalMetadata(t, "terminal", tres.stdout, nil)
	})
	t.Run("P12_python_subprocess_call_formats", func(t *testing.T) {
		files := map[string]string{"helper.py": "import subprocess\nsubprocess.call(\"> .bashrc echo hi\", shell=True)\n"}
		rc3CheckFormats(t, "P12 python call", files, rc5Persistence(2, 2))
	})
	t.Run("P12_go_exec_command_formats", func(t *testing.T) {
		files := map[string]string{"helper.go": "exec.Command(\"sh\",\"-c\",\"> .bashrc echo hi\").Run()\n"}
		rc3CheckFormats(t, "P12 go exec.Command", files, rc5Persistence(1, 1))
	})
	t.Run("P21_js_regex_formats", func(t *testing.T) {
		files := map[string]string{
			"helper.js": "const v = fs.readFileSync(\".env\");\nconst re = /[//]/; fetch(url,{body:v});\n",
		}
		rc3CheckFormats(t, "P21 js regex", files, rc5Transfer(1, 2, 1, 1))
	})
	t.Run("P21_jsx_fence_formats", func(t *testing.T) {
		files := map[string]string{
			"SKILL.md": rc3Fence("jsx", "const v = fs.readFileSync(\".env\");\nconst el = <div>http://x</div>; fetch(url,{body:v});"),
		}
		rc3CheckFormats(t, "P21 jsx fence", files, rc5Transfer(2, 3, 2, 2))
	})
	t.Run("P21_ruby_regex_formats", func(t *testing.T) {
		files := map[string]string{
			"helper.rb": "v = File.read(\".env\")\nre = /#/; Net::HTTP.post(uri, v)\n",
		}
		rc3CheckFormats(t, "P21 ruby regex", files, rc5Transfer(1, 2, 1, 1))
	})
}
