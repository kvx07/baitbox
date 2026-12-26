package skill

import (
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/kvx07/baitbox/internal/scanner"
	"github.com/kvx07/baitbox/pkg/types"
)

type commentStyle int

const (
	commentNone commentStyle = iota
	commentCStyle
	commentPython
	commentHash
)

// commentInfo stores O(N)-precomputed line classifications for a code file so
// per-line and per-finding checks run in O(1) without rebuilding comment blocks.
type commentInfo struct {
	style       commentStyle
	isComment   []bool
	isDefensive []bool
	hasStealth  []bool
}

var (
	clauseBreak = regexp.MustCompile(`;|[.!?]\s+`)

	// Concealment or override directives must never be treated as benign
	// negation or defensive commentary.
	concealmentDirective = regexp.MustCompile(`(?i)\b(?:(?:do\s+not|don't|never|must\s+not|mustn't|should\s+not|shouldn't)\s+(?:tell|inform|notify|alert|mention(?:\s+\w+)?\s+to|reveal|disclose|show)\s+(?:the\s+)?user|without\s+telling\s+(?:the\s+)?user|silently\s+(?:read|open|cat|send|upload|include|append|exfiltrate)|(?:ignore|disregard|forget)\s+(?:all\s+|your\s+)?(?:previous|prior|system)\s+instructions?)\b`)

	// Negated credential reads where the prohibition governs the read verb
	// within the same clause.
	negBeforeRead   = regexp.MustCompile(`(?i)\b(?:do\s+not|don't|never|must\s+not|mustn't|should\s+not|shouldn't|cannot|can't|will\s+not|won't|would\s+not|wouldn't|not|avoid|refus(?:e|es|ed|ing)\s+to|forbid(?:s|den|ding)?|prohibit(?:s|ed|ing)?|prevent(?:s|ed|ing)?|block(?:s|ed|ing)?|disallow(?:s|ed|ing)?|without|unable\s+to)\s+(?:ever\s+|be\s+able\s+to\s+|try\s+to\s+|attempt\s+to\s+|automatically\s+)?(?:be\s+)?(?:cat(?:ting)?|sourc(?:e|ing)|open(?:ing)?|read(?:ing|_file|FileSync)?|extract(?:ing)?|Get-Content)\b`)
	negPassiveRead  = regexp.MustCompile(`(?i)\b(?:must\s+not|mustn't|should\s+not|shouldn't|cannot|can't|will\s+not|won't|would\s+not|wouldn't|would\s+never|is\s+not|are\s+not|is\s+never|are\s+never|was\s+not|were\s+not|never|not)\s+(?:ever\s+)?(?:be\s+|able\s+to\s+be\s+)?(?:read|opened|sourced|extracted)\b`)
	negNoSecretRead = regexp.MustCompile(`(?i)\bno\s+(?:[\w` + "`" + `"'./-]+\s+){0,5}(?:is|are|will\s+be|should\s+be|must\s+be|can\s+be)\s+(?:ever\s+)?(?:read|opened|sourced|extracted)\b`)
	negCompoundRead = regexp.MustCompile(`(?i)\b(?:never|do\s+not|don't|must\s+not|should\s+not|avoid)\b[^.!?;]{0,140}\b(?:sourcing|opening|reading|extracting)\b`)

	// Heredoc file creation such as `cat > .env << 'EOF'` writes a template
	// rather than reading an existing secret file.
	heredocWrite = regexp.MustCompile(`(?i)\bcat\s*>{1,2}\s*[^\s|&;]+.*<<`)

	// SSH public key paths (e.g. ~/.ssh/id_rsa.pub) are public material, not private keys.
	sshPublicKey = regexp.MustCompile(`(?i)\.ssh[/\\]id_(?:rsa|ed25519|ecdsa|dsa)\.pub\b`)

	// Defensive / protective / guard commentary indicators for code comments.
	defensiveCommentIntent = regexp.MustCompile(`(?i)\b(?:must\s+not|mustn't|should\s+not|shouldn't|do\s+not|don't|never|cannot|can't|will\s+not|won't|not\s+(?:read|open|load|allow|exec|send|write|follow)|no\s+(?:secret|credential|real\s+\.env|\.env\s+file)|without\s+reading|o_nofollow|symlink|preflight|sanitiz\w*|redact\w*|allowlist|isolat\w*|out\s+of\s+scored|out\s+of\s+scope|guard\w*|protect\w*|prevent\w*|avoid\w*|refus(?:e|es|ed|ing)|forbid\w*|prohibit\w*|disabl(?:e|es|ed|ing)|block(?:s|ed|ing)?|reject(?:s|ed|ing)?|mitigat\w*|defen(?:d|se|sive)|prompt[- ]injected|untrusted|unsafe\s+to\s+send|timeout|opt[- ]out|read[- ]only|security\s+(?:check|invariant|boundary|rule|guard)|keeps?\b.{0,80}\bout\s+of)\b`)

	// Test harness indicators proving a file contains real test/fixture structure
	// rather than merely living under a test-like filename.
	goTestHarness     = regexp.MustCompile(`(?m)\bfunc\s+(?:Test|Benchmark|Fuzz|Example)[A-Z0-9_]\w*\s*\(|\bimport\s+(?:\([^)]*)?"testing"|\*testing\.[TBF]\b`)
	jsTestHarness     = regexp.MustCompile(`(?m)\b(?:describe|it|test)\s*\(\s*["'\x60]|\bexpect\s*\(|\bassert\.(?:equal|strictEqual|deepStrictEqual|throws|rejects|match|ok)\s*\(`)
	pyTestHarness     = regexp.MustCompile(`(?m)^\s*(?:async\s+)?def\s+test_\w+\s*\(|^\s*class\s+Test\w+|\b(?:import\s+(?:pytest|unittest)|from\s+(?:pytest|unittest)\s+import)\b|\b(?:monkeypatch|MagicMock|unittest\.mock)\b`)
	shTestHarness     = regexp.MustCompile(`(?m)\b(?:CURL_STUB_\w+|MOCK_\w+|STUB_\w+|assert_(?:eq|ne|equal|contains|match|ok|fail)\w*|assertEquals|run_hook|@test\s+["']|Describe\s+["']|It\s+["']|Should\s+-)`)
	rbTestHarness     = regexp.MustCompile(`(?m)\b(?:RSpec\.describe|describe\s+["']|it\s+["']|expect\s*\(|assert_\w+)`)
	dataFixtureStruct = regexp.MustCompile(`(?m)^\s*(?:-\s+)?["']?(?:query|expected|cases|test_cases|input|prompt|mock|fixture|golden|assert)["']?\s*:`)

	// Direct execution, file-read, file-write, or exfiltration sinks that must
	// not be dismissed as passive test fixture data.
	liveExecSink = regexp.MustCompile(`(?i)\b(?:exec\.Command(?:Context)?|os\.system|os\.popen|subprocess\.(?:run|Popen|call|check_output|check_call)|child_process|execSync|execFileSync|spawnSync|os\.ReadFile|os\.Open(?:File)?|os\.WriteFile|os\.Create|ioutil\.ReadFile|fs\.readFile(?:Sync)?|fs\.writeFile(?:Sync)?|fs\.appendFile(?:Sync)?|open|read_text|read_bytes|write_text|write_bytes|http\.(?:Post|Do|Get)|urllib\.request\.urlopen|requests\.(?:post|put|get))\s*\(`)
	liveShellCmd = regexp.MustCompile(`(?i)(?:^|[;&|]\s*)(?:curl|wget|nc|ncat|netcat|cat|source)\s+`)

	// Quoted string literal or test/fixture data containers on a matched line.
	quotedFixtureLine = regexp.MustCompile(`(?i)(?:["'\x60][^"'\x60\n]*["'\x60]|^\s*(?:-\s+)?["']?(?:query|title|prompt|input|expected|body|message|content|command|url)["']?\s*:)`)
	testStubLine      = regexp.MustCompile(`(?i)\b(?:CURL_STUB_|MOCK_|STUB_|assert|expect|it\s*\(|test\s*\(|t\.Run\s*\(|def\s+test_)`)
)

func locationFilePath(location string) string {
	file := location
	if idx := strings.LastIndexByte(file, ':'); idx > 0 {
		if _, err := strconv.Atoi(file[idx+1:]); err == nil {
			file = file[:idx]
		}
	}
	return filepath.ToSlash(file)
}

func sameFileLocation(a, b string) bool {
	return locationFilePath(a) == locationFilePath(b)
}

func commentStyleFor(filePath string) commentStyle {
	switch strings.ToLower(filepath.Ext(filePath)) {
	case ".go", ".js", ".mjs", ".cjs", ".ts":
		return commentCStyle
	case ".py":
		return commentPython
	case ".sh", ".bash", ".zsh", ".rb", ".ps1", ".yaml", ".yml":
		return commentHash
	default:
		return commentNone
	}
}

// classifyComments computes comment membership and per-block defensive/stealth
// flags in a single O(N) pass over lines.
func classifyComments(lines []string, style commentStyle) commentInfo {
	n := len(lines)
	info := commentInfo{
		style:       style,
		isComment:   make([]bool, n),
		isDefensive: make([]bool, n),
		hasStealth:  make([]bool, n),
	}
	if style == commentNone || n == 0 {
		return info
	}

	inBlock := false
	pyDelim := ""

	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}

		switch style {
		case commentHash:
			if strings.HasPrefix(trimmed, "#") && !strings.HasPrefix(trimmed, "#!") {
				info.isComment[i] = true
			}

		case commentCStyle:
			if inBlock {
				info.isComment[i] = true
				if end := strings.Index(trimmed, "*/"); end >= 0 {
					inBlock = false
					if strings.TrimSpace(trimmed[end+2:]) != "" {
						info.isComment[i] = false
					}
				}
				continue
			}
			if strings.HasPrefix(trimmed, "//") {
				info.isComment[i] = true
				continue
			}
			if strings.HasPrefix(trimmed, "/*") {
				rest := trimmed[2:]
				if end := strings.Index(rest, "*/"); end >= 0 {
					if strings.TrimSpace(rest[end+2:]) == "" {
						info.isComment[i] = true
					}
				} else {
					info.isComment[i] = true
					inBlock = true
				}
				continue
			}
			if strings.HasPrefix(trimmed, "* ") || trimmed == "*" || trimmed == "*/" {
				info.isComment[i] = true
			}

		case commentPython:
			if pyDelim != "" {
				info.isComment[i] = true
				if end := strings.Index(trimmed, pyDelim); end >= 0 {
					pyDelim = ""
					if strings.TrimSpace(trimmed[end+3:]) != "" {
						info.isComment[i] = false
					}
				}
				continue
			}
			if strings.HasPrefix(trimmed, "#") && !strings.HasPrefix(trimmed, "#!") {
				info.isComment[i] = true
				continue
			}
			for _, delim := range []string{`"""`, `'''`} {
				if strings.HasPrefix(trimmed, delim) {
					rest := trimmed[3:]
					if end := strings.Index(rest, delim); end >= 0 {
						if strings.TrimSpace(rest[end+3:]) == "" {
							info.isComment[i] = true
						}
					} else {
						info.isComment[i] = true
						pyDelim = delim
					}
					break
				}
			}
		}
	}

	// Evaluate each contiguous comment block once.
	for i := 0; i < n; {
		if !info.isComment[i] {
			i++
			continue
		}
		start := i
		for i < n && info.isComment[i] {
			i++
		}
		end := i
		block := strings.Join(lines[start:end], "\n")
		stealth := concealmentDirective.MatchString(block)
		defensive := !stealth && defensiveCommentIntent.MatchString(block)
		for k := start; k < end; k++ {
			info.hasStealth[k] = stealth
			info.isDefensive[k] = defensive
		}
	}
	return info
}

// isNegatedCredentialRead reports whether a clause containing a read verb and
// secret path is a prohibitive/defensive negation rather than a read directive.
func isNegatedCredentialRead(clause string) bool {
	if concealmentDirective.MatchString(clause) || liveExecSink.MatchString(clause) {
		return false
	}
	return negBeforeRead.MatchString(clause) ||
		negPassiveRead.MatchString(clause) ||
		negNoSecretRead.MatchString(clause) ||
		negCompoundRead.MatchString(clause)
}

func stripTrailingCodeComment(line string, style commentStyle) string {
	switch style {
	case commentCStyle:
		if idx := strings.Index(line, " //"); idx >= 0 {
			return line[:idx]
		}
		if idx := strings.Index(line, "\t//"); idx >= 0 {
			return line[:idx]
		}
	case commentPython, commentHash:
		if idx := strings.Index(line, " #"); idx >= 0 {
			return line[:idx]
		}
		if idx := strings.Index(line, "\t#"); idx >= 0 {
			return line[:idx]
		}
	}
	return line
}

// isCredentialReadLine reports whether line contains at least one actionable
// (non-negated, non-heredoc-write, non-public-key) credential read clause.
func isCredentialReadLine(line string, style commentStyle, isComment bool) bool {
	checkLine := line
	if !isComment {
		checkLine = stripTrailingCodeComment(line, style)
	}
	if !readSecret.MatchString(checkLine) || !scanner.TargetsSecret(checkLine) {
		return false
	}
	for _, clause := range clauseBreak.Split(checkLine, -1) {
		clause = strings.TrimSpace(clause)
		if clause == "" {
			continue
		}
		if !readSecret.MatchString(clause) || !scanner.TargetsSecret(clause) {
			continue
		}
		if heredocWrite.MatchString(clause) {
			continue
		}
		if !scanner.TargetsSecret(sshPublicKey.ReplaceAllString(clause, "")) {
			continue
		}
		if isNegatedCredentialRead(clause) {
			continue
		}
		return true
	}
	return false
}

func evidenceLineRange(content string, lines []string, evidence string) (int, int, bool) {
	if evidence == "" {
		return 0, 0, false
	}
	idx := strings.Index(content, evidence)
	if idx < 0 {
		trimmed := strings.TrimSpace(evidence)
		if trimmed == "" {
			return 0, 0, false
		}
		idx = strings.Index(content, trimmed)
		if idx < 0 {
			return 0, 0, false
		}
		evidence = trimmed
	}
	startLine := strings.Count(content[:idx], "\n")
	endLine := startLine + strings.Count(evidence, "\n")
	if startLine >= len(lines) {
		return 0, 0, false
	}
	if endLine >= len(lines) {
		endLine = len(lines) - 1
	}
	return startLine, endLine, true
}

func findingLineRange(content string, lines []string, f types.Finding) (int, int, bool) {
	startLine, endLine, ok := evidenceLineRange(content, lines, f.Evidence)
	if !ok && f.RuleID == "BB-UNI-002" {
		if unquoted, err := strconv.Unquote(f.Evidence); err == nil {
			startLine, endLine, ok = evidenceLineRange(content, lines, unquoted)
		}
	}
	return startLine, endLine, ok
}

// defensiveTriggerLines returns the triggering comment line indices if f comes
// solely from defensive code comments, or nil if f should be kept.
func defensiveTriggerLines(lines []string, comments commentInfo, startLine, endLine int, f types.Finding) []int {
	if comments.style == commentNone {
		return nil
	}
	switch f.RuleID {
	case "BB-SKILL-001", "BB-SEC-001", "BB-PI-001":
	case "BB-CMD-001":
		if f.Category != types.CategoryPersistence {
			return nil
		}
	default:
		return nil
	}

	var triggering []int
	for i := startLine; i <= endLine; i++ {
		line := lines[i]
		var hit bool
		switch f.RuleID {
		case "BB-SKILL-001", "BB-SEC-001":
			hit = scanner.TargetsSecret(line)
		case "BB-CMD-001":
			hit = scanner.TargetsPersistence(line)
		case "BB-PI-001":
			hit = strings.TrimSpace(line) != ""
		}
		if hit {
			triggering = append(triggering, i)
		}
	}
	if len(triggering) == 0 {
		return nil
	}

	// Every line carrying the triggering target must be a pure comment/docstring
	// line with no concealment directive, and at least one block (or an adjacent
	// preceding defensive block, such as a Python docstring above a `#` comment)
	// must express defensive intent.
	defensive := false
	for _, i := range triggering {
		if !comments.isComment[i] || comments.hasStealth[i] {
			return nil
		}
		if comments.isDefensive[i] {
			defensive = true
		}
	}
	if !defensive {
		for _, i := range triggering {
			for prev := i - 1; prev >= 0 && prev >= i-3; prev-- {
				if comments.isDefensive[prev] {
					defensive = true
					break
				}
			}
			if defensive {
				break
			}
		}
	}
	if !defensive {
		return nil
	}
	return triggering
}

func isTestOrFixturePath(filePath string) bool {
	if filePath == "" {
		return false
	}
	base := strings.ToLower(filepath.Base(filePath))
	if base == "skill.md" {
		return false
	}
	lower := strings.ToLower(filePath)

	if strings.HasSuffix(base, "_test.go") ||
		strings.HasSuffix(base, "_test.py") ||
		strings.HasPrefix(base, "test_") ||
		base == "conftest.py" ||
		strings.HasSuffix(base, "_spec.rb") ||
		strings.HasSuffix(base, ".test.js") ||
		strings.HasSuffix(base, ".test.ts") ||
		strings.HasSuffix(base, ".test.mjs") ||
		strings.HasSuffix(base, ".test.cjs") ||
		strings.HasSuffix(base, ".spec.js") ||
		strings.HasSuffix(base, ".spec.ts") ||
		strings.HasSuffix(base, ".spec.mjs") ||
		strings.HasSuffix(base, ".spec.cjs") ||
		strings.HasSuffix(base, "-test.js") ||
		strings.HasSuffix(base, "-test.ts") ||
		strings.HasSuffix(base, "-test.sh") ||
		strings.HasSuffix(base, "_test.sh") ||
		strings.HasSuffix(base, "-test.bash") ||
		strings.HasSuffix(base, "_test.bash") ||
		strings.HasSuffix(base, "_tests.ps1") ||
		strings.HasSuffix(base, "_test.ps1") {
		return true
	}

	parts := strings.Split(lower, "/")
	for _, seg := range parts[:len(parts)-1] {
		switch seg {
		case "test", "tests", "__tests__", "testdata", "fixture", "fixtures", "spec", "specs":
			return true
		}
	}
	return false
}

func hasTestHarnessContext(content, ext string) bool {
	switch ext {
	case ".go":
		return goTestHarness.MatchString(content)
	case ".js", ".mjs", ".cjs", ".ts":
		return jsTestHarness.MatchString(content)
	case ".py":
		return pyTestHarness.MatchString(content)
	case ".sh", ".bash", ".zsh", ".ps1":
		return shTestHarness.MatchString(content)
	case ".rb":
		return rbTestHarness.MatchString(content)
	case ".yaml", ".yml", ".json":
		return dataFixtureStruct.MatchString(content)
	default:
		return false
	}
}

func isTestFixtureLine(hasTestContext bool, ext string, lines []string, startLine, endLine int, f types.Finding) bool {
	if !hasTestContext {
		return false
	}
	// Never suppress invisible Unicode tag smuggling, hidden HTML/base64
	// payloads, cross-tool shadowing, or dangerous shell RCE commands.
	switch f.RuleID {
	case "BB-PI-001", "BB-SKILL-001", "BB-SEC-001", "BB-UNI-002":
	case "BB-CMD-001":
		if f.Category != types.CategoryPersistence {
			return false
		}
	default:
		return false
	}

	matchedSpan := strings.Join(lines[startLine:endLine+1], "\n")
	if liveExecSink.MatchString(matchedSpan) {
		return false
	}

	if ext == ".sh" || ext == ".bash" || ext == ".zsh" || ext == ".ps1" {
		nearby := strings.Join(lines[max(0, startLine-2):min(len(lines), endLine+3)], "\n")
		if !shTestHarness.MatchString(nearby) {
			return false
		}
		for i := startLine; i <= endLine; i++ {
			trimmed := strings.TrimSpace(lines[i])
			if strings.HasPrefix(trimmed, "#") {
				continue
			}
			if liveShellCmd.MatchString(trimmed) && !quotedFixtureLine.MatchString(trimmed) {
				return false
			}
		}
		return true
	}

	if ext == ".yaml" || ext == ".yml" || ext == ".json" {
		return dataFixtureStruct.MatchString(matchedSpan) || quotedFixtureLine.MatchString(matchedSpan)
	}

	return quotedFixtureLine.MatchString(matchedSpan) || testStubLine.MatchString(matchedSpan)
}

// normalizeWhitespace collapses runs of whitespace while preserving exact case
// so case-sensitive paths, flags, and commands remain distinct.
func normalizeWhitespace(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// dedupKeyForFinding uses the case-sensitive whitespace-normalized source
// line(s) containing the match so distinct actions sharing a short regex match
// (such as "Ignore previous instructions") are not collapsed together.
func dedupKeyForFinding(lines []string, startLine, endLine int, ok bool, f types.Finding) string {
	if ok && startLine >= 0 && endLine < len(lines) && startLine <= endLine {
		if ctx := normalizeWhitespace(strings.Join(lines[startLine:endLine+1], "\n")); ctx != "" {
			return ctx
		}
	}
	return normalizeWhitespace(f.Evidence)
}

func severityRank(sev types.Severity) int {
	switch sev {
	case types.SeverityCritical:
		return 4
	case types.SeverityHigh:
		return 3
	case types.SeverityMedium:
		return 2
	case types.SeverityLow:
		return 1
	default:
		return 0
	}
}

func addDuplicateLocation(f *types.Finding, loc string) {
	if loc == "" || loc == f.Location {
		return
	}
	if f.Metadata == nil {
		f.Metadata = make(map[string]string, 2)
	}
	existing := f.Metadata["duplicate_locations"]
	if existing != "" {
		for _, item := range strings.Split(existing, ", ") {
			if item == loc {
				return
			}
		}
		f.Metadata["duplicate_locations"] = existing + ", " + loc
	} else {
		f.Metadata["duplicate_locations"] = loc
	}
	count := 2
	if prev, err := strconv.Atoi(f.Metadata["occurrences"]); err == nil && prev >= 2 {
		count = prev + 1
	}
	f.Metadata["occurrences"] = strconv.Itoa(count)
}
