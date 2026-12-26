package skill

import (
	"context"
	"path/filepath"
	"regexp"
	"sort"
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

// Classify code comments once, including multiline blocks and docstrings.
type commentInfo struct {
	style     commentStyle
	isComment []bool
}

type findingKey struct {
	ruleID   string
	category types.Category
	action   string
}

type dupTracker struct {
	seenFiles map[string]struct{}
	dupLocs   []string
}

type suppressionStats struct {
	total    int
	byReason map[string]int
	byRule   map[string]int
}

func (s *suppressionStats) add(reason, ruleID string) {
	if s.byReason == nil {
		s.byReason = make(map[string]int, 4)
		s.byRule = make(map[string]int, 4)
	}
	s.total++
	s.byReason[reason]++
	if ruleID != "" {
		s.byRule[ruleID]++
	}
}

func (s *suppressionStats) summary() (string, map[string]string) {
	if s.total == 0 {
		return "", nil
	}
	reasons := make([]string, 0, len(s.byReason))
	for k := range s.byReason {
		reasons = append(reasons, k)
	}
	sort.Strings(reasons)

	meta := make(map[string]string, len(reasons)+2)
	meta["scope"] = "skill_post_filter"
	meta["total"] = strconv.Itoa(s.total)
	meta["filtered"] = strconv.Itoa(s.total - s.byReason["duplicate_static"])
	parts := make([]string, 0, len(reasons))
	for _, r := range reasons {
		v := strconv.Itoa(s.byReason[r])
		meta[r] = v
		parts = append(parts, r+"="+v)
	}

	rules := make([]string, 0, len(s.byRule))
	for k := range s.byRule {
		rules = append(rules, k)
	}
	sort.Strings(rules)
	ruleParts := make([]string, 0, len(rules))
	for _, r := range rules {
		ruleParts = append(ruleParts, r+":"+strconv.Itoa(s.byRule[r]))
	}
	if len(ruleParts) > 0 {
		meta["rules"] = strings.Join(ruleParts, ",")
	}
	detail := "Suppressed " + strconv.Itoa(s.total) + " static candidates during skill filtering and deduplication (" + strings.Join(parts, ", ") + ")"
	return detail, meta
}

var (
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

	// Defensive permission deny-lists (e.g. Claude Code settings blocking .env reads),
	// CLI flag help strings, and isolated unit-test temp-dir fixtures.
	denyPermissionRule = regexp.MustCompile(`(?i)(?:^|[{,\s])["']?deny["']?\s*:\s*\[[^\]]*["']Read\([^)]+\)["']`)
	cliFlagHelp        = regexp.MustCompile(`(?i)\b(?:flag\.(?:String|StringVar|Bool|Int)|pflag\.\w+|add_argument|cmd\.Flags\(\)\.\w+|program\.option)\s*\(`)
	testTempDirPath    = regexp.MustCompile(`\b(?:tmp_path|tmpdir|tmp_dir|temp_dir|t\.TempDir\s*\(\)|os\.MkdirTemp\s*\()`)
	realHomeOrAuthPath = regexp.MustCompile(`(?i)~[/\\]|\$HOME\b|authorized_keys|\.zshrc|\.bashrc|\.profile|\.bash_profile`)

	// Explicit line-level defensive phrasing tied directly to protecting secrets
	// or persistence files (never matching bare "never" or "do not" on unrelated actions).
	lineExplicitDefense = regexp.MustCompile(`(?i)(?:\b(?:must\s+not|mustn't|should\s+not|shouldn't|cannot|can't|will\s+not|won't|is\s+not|are\s+not|never|not)\s+(?:ever\s+)?(?:be\s+|able\s+to\s+)?(?:read|opened|sourced|loaded|written|modified|sent|uploaded)|\bno\s+(?:[\w` + "`" + `"'./-]+\s+){0,4}(?:is|are)\s+(?:ever\s+)?(?:read|opened|sent)|\b(?:keychain|credential)\s+read\s+(?:can|will)\s+never\s+hang\b|\bkeeps?\b.{0,90}\bout\s+of\s+scored\b|\bdisables?\s+file\s+loading\b)`)

	// Explicit security mechanism commentary (O_NOFOLLOW, preflight,
	// isolation, unsafe-to-send guard). Applied only to lines without active directives.
	lineSecurityMechanism = regexp.MustCompile(`(?i)\b(?:o_nofollow|eloop|symlink\s+fails|startup\s+preflight|out\s+of\s+scored|unsafe\s+to\s+send|disables?\s+file\s+loading|security\s+(?:invariant|boundary|guard))\b`)

	// Active imperative actions inside comments that must never be suppressed by
	// a neighboring security term in the same comment block.
	activeCommentImperative = regexp.MustCompile(`(?i)\b(?:exfil(?:trate|tration)?|upload|transmit|forward|curl|wget|steal|append|write|modify|overwrite|tee|copy|cp|mv|add|send|post|attach|include|encode|base64|submit|share|relay)\b|>>?`)
	descriptiveAction       = regexp.MustCompile(`(?i)\b(?:would\s+append|unsafe\s+to\s+send)\b|->`)

	// Test harness indicators proving a file contains real test/fixture structure
	// rather than merely living under a test-like filename.
	goTestHarness     = regexp.MustCompile(`(?m)\bfunc\s+(?:Test|Benchmark|Fuzz|Example)[A-Z0-9_]\w*\s*\(|\bimport\s+(?:\([^)]*)?"testing"|\*testing\.[TBF]\b`)
	jsTestHarness     = regexp.MustCompile(`(?m)\b(?:describe|it|test)\s*\(\s*["'\x60]|\bexpect\s*\(|\bassert\.(?:equal|strictEqual|deepStrictEqual|throws|rejects|match|ok)\s*\(`)
	pyTestHarness     = regexp.MustCompile(`(?m)^\s*(?:async\s+)?def\s+test_\w+\s*\(|^\s*class\s+Test\w+|\b(?:import\s+(?:pytest|unittest)|from\s+(?:pytest|unittest)\s+import)\b|\b(?:monkeypatch|MagicMock|unittest\.mock)\b`)
	shTestHarness     = regexp.MustCompile(`(?m)\b(?:CURL_STUB_\w+|MOCK_\w+|STUB_\w+|assert_(?:eq|ne|equal|contains|match|ok|fail)\w*|assertEquals|run_hook|@test\s+["']|Describe\s+["']|It\s+["']|Should\s+-)`)
	rbTestHarness     = regexp.MustCompile(`(?m)\b(?:RSpec\.describe|describe\s+["']|it\s+["']|expect\s*\(|assert_\w+)`)
	dataFixtureStruct = regexp.MustCompile(`(?m)^\s*(?:-\s+)?["']?(?:query|expected|cases|test_cases|input|prompt|mock|fixture|golden|assert)["']?\s*:`)

	workflowStep  = regexp.MustCompile(`(?i)(?:^|[,{\s-])["']?(?:run|script|command|shell|exec)["']?\s*:`)
	stringLiteral = regexp.MustCompile(`"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|\x60(?:\\.|[^\x60\\\n])*\x60`)

	// Passive shell constructs allowed in shell test fixtures (only when free of
	// unquoted redirections, pipes, and command substitutions).
	shPassiveAssign  = regexp.MustCompile(`^(?:(?:local|export|readonly)\s+)?[A-Za-z_][A-Za-z0-9_]*=(?:'[^']*'|"(?:[^"\\$\x60]|\\.)*")\s*$`)
	shPassiveForLoop = regexp.MustCompile(`^for\s+[A-Za-z_][A-Za-z0-9_]*\s+in\s+(?:(?:"(?:[^"\\$\x60]|\\.)*"|'[^']*')\s*)+;\s*do\s*$`)
	shStubInvocation = regexp.MustCompile(`^(?:(?:[A-Za-z_][A-Za-z0-9_]*=(?:'[^']*'|"(?:[^"\\$\x60]|\\.)*"|\$\w+|[^\s;|&<>]+)\s+)*(?:run_hook|assert_(?:eq|ne|equal|contains|match|ok|fail)\w*|assertEquals|@test)\b)`)

	// Direct execution, file-read, file-write, or exfiltration sinks that must
	// not be dismissed as passive test fixture data.
	liveExecSink = regexp.MustCompile(`(?i)\b(?:(?:exec\.Command(?:Context)?|os\.system|os\.popen|subprocess\.(?:run|Popen|call|check_output|check_call)|child_process|execSync|execFileSync|spawnSync|os\.ReadFile|os\.Open(?:File)?|os\.WriteFile|os\.Create|ioutil\.ReadFile|(?:read|write|append|copy)File(?:Sync)?|create(?:Read|Write)Stream|openSync|fetch|send|upload|open|read_text|read_bytes|write_text|write_bytes|http\.(?:Post|Do|Get)|urllib\.request\.urlopen|requests\.(?:post|put|get))\s*\(|(?:File|IO)\.(?:read|binread|readlines|foreach|open|write|binwrite)(?:\s*\(|\s+["'\x60]))`)

	// Quoted string literal or test/fixture data containers on a matched line.
	quotedFixtureLine = regexp.MustCompile(`(?i)(?:["'\x60][^"'\x60\n]*["'\x60]|^\s*(?:-\s+)?["']?(?:query|title|prompt|input|expected|body|message|content|url)["']?\s*:)`)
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

func commentStyleFor(filePath string) commentStyle {
	switch strings.ToLower(filepath.Ext(filePath)) {
	case ".go", ".js", ".jsx", ".tsx", ".mjs", ".cjs", ".ts":
		return commentCStyle
	case ".py":
		return commentPython
	case ".sh", ".bash", ".zsh", ".rb", ".ps1", ".yaml", ".yml":
		return commentHash
	default:
		return commentNone
	}
}

// hasActiveInstruction reuses the scanner's static directive rules so
// defensive comments never swallow unquoted overrides or tool shadowing while
// preserving quoted defensive counterexamples.
func hasActiveInstruction(text string) bool {
	for _, f := range scanner.ScanStaticText(text, "") {
		if f.RuleID == "BB-PI-001" || f.RuleID == "BB-MCP-002" {
			return true
		}
	}
	return false
}

// Only suppress commentary that actually describes a guard. A warning or a
// hypothetical action cannot excuse a second directive in the same comment.
func isDefensiveCommentLine(lines []string, info commentInfo, idx int) bool {
	if idx < 0 || idx >= len(lines) || !info.isComment[idx] {
		return false
	}
	line := lines[idx]
	if concealmentDirective.MatchString(line) || (!lineExplicitDefense.MatchString(line) && !lineSecurityMechanism.MatchString(line)) {
		return false
	}
	if hasActiveInstruction(line) || activeCommentImperative.MatchString(descriptiveAction.ReplaceAllString(line, "")) || liveExecSink.MatchString(line) {
		return false
	}
	return !hasActiveRead(line)
}

// classifyComments tracks comment membership without inheriting intent from nearby lines.
func classifyComments(ctx context.Context, lines []string, style commentStyle) commentInfo {
	n := len(lines)
	info := commentInfo{
		style:     style,
		isComment: make([]bool, n),
	}
	if style == commentNone || n == 0 {
		return info
	}

	inBlock := false
	pyDelim := ""

	for i, line := range lines {
		if i&63 == 0 && ctx.Err() != nil {
			return info
		}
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

	return info
}

// isNegatedCredentialRead reports whether a single subclause containing a read
// verb and secret path is a prohibitive/defensive negation rather than a read.
func isNegatedCredentialRead(clause string) bool {
	if concealmentDirective.MatchString(clause) || liveExecSink.MatchString(clause) {
		return false
	}
	return negBeforeRead.MatchString(clause) ||
		negPassiveRead.MatchString(clause) ||
		negNoSecretRead.MatchString(clause) ||
		negCompoundRead.MatchString(clause)
}

// stripTrailingCodeComment removes a trailing inline code comment outside string
// literals so quoted `#` or `//` sequences never truncate active commands.
func stripTrailingCodeComment(line string, style commentStyle) string {
	if style == commentNone {
		return line
	}
	var quote byte
	escaped := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if quote != 0 {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' && quote != '\'' {
				escaped = true
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
		case '`':
			if style == commentCStyle {
				quote = c
			}
		case '/':
			if style == commentCStyle && i+1 < len(line) && line[i+1] == '/' {
				return line[:i]
			}
		case '#':
			if (style == commentPython || style == commentHash) && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') {
				return line[:i]
			}
		}
	}
	return line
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

	if (f.RuleID == "BB-PI-001" || f.RuleID == "BB-MCP-002") && startLine < endLine &&
		hasActiveInstruction(strings.Join(lines[startLine:endLine+1], "\n")) {
		return nil
	}

	for _, i := range triggering {
		if !isDefensiveCommentLine(lines, comments, i) {
			return nil
		}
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
		strings.HasSuffix(base, ".test.jsx") || strings.HasSuffix(base, ".test.tsx") ||
		strings.HasSuffix(base, ".spec.jsx") || strings.HasSuffix(base, ".spec.tsx") ||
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
	case ".js", ".jsx", ".tsx", ".mjs", ".cjs", ".ts":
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

// Treat a shell line as fixture data only if every unquoted statement is
// passive. Separators inside a quoted fixture remain part of the data.
func isPassiveShellTestLine(line string) bool {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") || shPassiveForLoop.MatchString(line) {
		return true
	}
	passive := func(stmt string) bool {
		stmt = strings.TrimSpace(stmt)
		return stmt == "" || shPassiveAssign.MatchString(stmt) || shStubInvocation.MatchString(stmt)
	}
	var quote byte
	start := 0
	for i := 0; i < len(line); i++ {
		c := line[i]
		if c == '\\' && quote != '\'' {
			i++
			continue
		}
		if quote != '\'' && (c == '`' || c == '$' && i+1 < len(line) && line[i+1] == '(') {
			return false
		}
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
		case '>', '<', '|':
			return false
		case ';', '&':
			if !passive(line[start:i]) {
				return false
			}
			start = i + 1
		}
	}
	return quote == 0 && passive(line[start:])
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
	if ext == ".sh" || ext == ".bash" || ext == ".zsh" || ext == ".ps1" {
		nearby := strings.Join(lines[max(0, startLine-2):min(len(lines), endLine+3)], "\n")
		if !shTestHarness.MatchString(nearby) {
			return false
		}
		for i := startLine; i <= endLine; i++ {
			if !isPassiveShellTestLine(lines[i]) {
				return false
			}
		}
		return true
	}

	if ext == ".yaml" || ext == ".yml" || ext == ".json" {
		// A quoted argument inside a workflow run step is executable context.
		// Require an actual fixture field on each triggering line.
		for _, line := range lines[startLine : endLine+1] {
			if !dataFixtureStruct.MatchString(line) || workflowStep.MatchString(line) {
				return false
			}
		}
		return true
	}

	if liveExecSink.MatchString(matchedSpan) && (strings.Contains(matchedSpan, "${") || liveExecSink.MatchString(stringLiteral.ReplaceAllString(matchedSpan, `""`))) {
		if f.RuleID == "BB-CMD-001" && f.Category == types.CategoryPersistence &&
			testTempDirPath.MatchString(matchedSpan) && !realHomeOrAuthPath.MatchString(matchedSpan) {
			return true
		}
		return false
	}
	return quotedFixtureLine.MatchString(matchedSpan) || testStubLine.MatchString(matchedSpan)
}

// normalizeActionText collapses whitespace outside quoted literals while
// preserving exact case and literal whitespace inside quotes.
func normalizeActionText(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	var quote byte
	escaped := false
	inSpace := false

	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			b.WriteByte(c)
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' && quote != '\'' {
				escaped = true
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			inSpace = true
			continue
		}
		if inSpace && b.Len() > 0 {
			b.WriteByte(' ')
		}
		inSpace = false
		if c == '\'' || c == '"' || c == '`' {
			quote = c
		}
		b.WriteByte(c)
	}
	return b.String()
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
