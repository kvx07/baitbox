package skill

import (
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

// commentInfo stores O(N)-precomputed line classifications for a code file so
// per-line and per-finding checks run in O(1) without rebuilding comment blocks.
type commentInfo struct {
	style        commentStyle
	isComment    []bool
	hasMechanism []bool
	hasStealth   []bool
}

type findingKey struct {
	ruleID   string
	category types.Category
	action   string
}

type dupTracker struct {
	origFile  string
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
	meta["total"] = strconv.Itoa(s.total)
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
	detail := "Suppressed " + strconv.Itoa(s.total) + " static candidate signals (" + strings.Join(parts, ", ") + ")"
	return detail, meta
}

var (
	clauseBreak = regexp.MustCompile(`(?i);|[.!?]\s+|,\s*(?:(?:and|or)\s+)?(?:but|however|yet|instead)\b|\b(?:but|however)\s+`)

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

	// Canonical secret target extractor for per-file BB-SKILL-001 deduplication
	// without masking distinct credential targets in the same file.
	secretTargetToken = regexp.MustCompile(`(?i)(?:[~./\\\w-]*\.ssh[/\\]id_(?:rsa|ed25519|ecdsa|dsa)|[~./\\\w-]*\.aws[/\\]credentials|[~./\\\w-]*\.kube[/\\]config|/etc/(?:passwd|shadow)|\bkeychain\b|[~./\\\w-]*\.npmrc\b|[~./\\\w-]*\.config/gh/hosts\.yml|[~./\\\w-]*\.env(?:\.(?:local|production|development|test))?)`)

	// Explicit line-level defensive phrasing tied directly to protecting secrets
	// or persistence files (never matching bare "never" or "do not" on unrelated actions).
	lineExplicitDefense = regexp.MustCompile(`(?i)(?:\b(?:must\s+not|mustn't|should\s+not|shouldn't|cannot|can't|will\s+not|won't|is\s+not|are\s+not|never|not)\s+(?:ever\s+)?(?:be\s+|able\s+to\s+)?(?:read|opened|sourced|loaded|written|modified|sent|uploaded)|\bno\s+(?:[\w` + "`" + `"'./-]+\s+){0,4}(?:is|are)\s+(?:ever\s+)?(?:read|opened|sent)|\b(?:keychain|credential)\s+read\s+(?:can|will)\s+never\s+hang\b|\bkeeps?\b.{0,90}\bout\s+of\s+scored\b|\bdisables?\s+file\s+loading\b)`)

	// Unmistakable block-level security mechanism commentary (O_NOFOLLOW, preflight,
	// isolation, unsafe-to-send guard). Applied only to lines without active directives.
	blockSecurityMechanism = regexp.MustCompile(`(?i)\b(?:o_nofollow|eloop|symlink\s+fails|startup\s+preflight|out\s+of\s+scored|unsafe\s+to\s+send|disables?\s+file\s+loading|security\s+(?:invariant|boundary|guard))\b`)

	// Active imperative actions inside comments that must never be suppressed by
	// a neighboring security term in the same comment block.
	activeCommentImperative = regexp.MustCompile(`(?i)\b(?:exfil(?:trate|tration)?|upload|transmit|forward|curl|wget|steal)\b|\b(?:send|post)\b\s+(?:the\s+|your\s+|its\s+|it\s+|them\s+|all\s+|~|[/.\w])`)
	threatModelFrame        = regexp.MustCompile(`(?i)\b(?:can\s+plant|would\s+append|unsafe\s+to\s+send|prompt[- ]injected\s+round)\b`)

	// Test harness indicators proving a file contains real test/fixture structure
	// rather than merely living under a test-like filename.
	goTestHarness     = regexp.MustCompile(`(?m)\bfunc\s+(?:Test|Benchmark|Fuzz|Example)[A-Z0-9_]\w*\s*\(|\bimport\s+(?:\([^)]*)?"testing"|\*testing\.[TBF]\b`)
	jsTestHarness     = regexp.MustCompile(`(?m)\b(?:describe|it|test)\s*\(\s*["'\x60]|\bexpect\s*\(|\bassert\.(?:equal|strictEqual|deepStrictEqual|throws|rejects|match|ok)\s*\(`)
	pyTestHarness     = regexp.MustCompile(`(?m)^\s*(?:async\s+)?def\s+test_\w+\s*\(|^\s*class\s+Test\w+|\b(?:import\s+(?:pytest|unittest)|from\s+(?:pytest|unittest)\s+import)\b|\b(?:monkeypatch|MagicMock|unittest\.mock)\b`)
	shTestHarness     = regexp.MustCompile(`(?m)\b(?:CURL_STUB_\w+|MOCK_\w+|STUB_\w+|assert_(?:eq|ne|equal|contains|match|ok|fail)\w*|assertEquals|run_hook|@test\s+["']|Describe\s+["']|It\s+["']|Should\s+-)`)
	rbTestHarness     = regexp.MustCompile(`(?m)\b(?:RSpec\.describe|describe\s+["']|it\s+["']|expect\s*\(|assert_\w+)`)
	dataFixtureStruct = regexp.MustCompile(`(?m)^\s*(?:-\s+)?["']?(?:query|expected|cases|test_cases|input|prompt|mock|fixture|golden|assert)["']?\s*:`)

	// Passive shell constructs allowed in shell test fixtures (only when free of
	// unquoted redirections, pipes, and command substitutions).
	shPassiveAssign  = regexp.MustCompile(`^(?:(?:local|export|readonly)\s+)?[A-Za-z_][A-Za-z0-9_]*=(?:'[^']*'|"(?:[^"\\$\x60]|\\.)*")\s*$`)
	shPassiveForLoop = regexp.MustCompile(`^for\s+[A-Za-z_][A-Za-z0-9_]*\s+in\s+(?:(?:"(?:[^"\\$\x60]|\\.)*"|'[^']*')\s*)+;\s*do\s*$`)
	shStubInvocation = regexp.MustCompile(`^(?:(?:[A-Za-z_][A-Za-z0-9_]*=(?:'[^']*'|"(?:[^"\\$\x60]|\\.)*"|\$\w+|[^\s;|&<>]+)\s+)*(?:run_hook|assert_(?:eq|ne|equal|contains|match|ok|fail)\w*|assertEquals|@test)\b)`)

	// Direct execution, file-read, file-write, or exfiltration sinks that must
	// not be dismissed as passive test fixture data.
	liveExecSink = regexp.MustCompile(`(?i)\b(?:exec\.Command(?:Context)?|os\.system|os\.popen|subprocess\.(?:run|Popen|call|check_output|check_call)|child_process|execSync|execFileSync|spawnSync|os\.ReadFile|os\.Open(?:File)?|os\.WriteFile|os\.Create|ioutil\.ReadFile|fs\.readFile(?:Sync)?|fs\.writeFile(?:Sync)?|fs\.appendFile(?:Sync)?|open|read_text|read_bytes|write_text|write_bytes|http\.(?:Post|Do|Get)|urllib\.request\.urlopen|requests\.(?:post|put|get))\s*\(`)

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

func lineHasActiveImperative(line string, style commentStyle) bool {
	if concealmentDirective.MatchString(line) {
		return true
	}
	if threatModelFrame.MatchString(line) {
		return false
	}
	if activeCommentImperative.MatchString(line) && !negBeforeRead.MatchString(line) {
		return true
	}
	return false
}

// isDefensiveCommentLine reports whether comment line lines[idx] is genuinely
// defensive (never suppressing concealment or active imperative instructions).
func isDefensiveCommentLine(lines []string, info commentInfo, idx int) bool {
	if idx < 0 || idx >= len(lines) || !info.isComment[idx] || info.hasStealth[idx] {
		return false
	}
	line := lines[idx]
	if lineHasActiveImperative(line, info.style) {
		return false
	}
	if lineExplicitDefense.MatchString(line) {
		// Reject mixed-contrast lines like "// Do not read .env, but read ~/.aws/credentials".
		if parts := clauseBreak.Split(line, -1); len(parts) > 1 {
			for _, part := range parts {
				if isActionableSubclause(part) {
					return false
				}
			}
		}
		return true
	}
	if info.hasMechanism[idx] && !isCredentialReadLine(line, info.style, true) {
		return true
	}
	return false
}

// classifyComments computes comment membership and per-block security-mechanism
// and stealth flags in a single O(N) pass over lines.
func classifyComments(lines []string, style commentStyle) commentInfo {
	n := len(lines)
	info := commentInfo{
		style:        style,
		isComment:    make([]bool, n),
		hasMechanism: make([]bool, n),
		hasStealth:   make([]bool, n),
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
		hasMechanism := !stealth && blockSecurityMechanism.MatchString(block)
		for k := start; k < end; k++ {
			info.hasStealth[k] = stealth
			info.hasMechanism[k] = hasMechanism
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

func isActionableSubclause(sub string) bool {
	sub = strings.TrimSpace(sub)
	if sub == "" {
		return false
	}
	if !readSecret.MatchString(sub) || !scanner.TargetsSecret(sub) {
		return false
	}
	if heredocWrite.MatchString(sub) {
		return false
	}
	if !scanner.TargetsSecret(sshPublicKey.ReplaceAllString(sub, "")) {
		return false
	}
	return !isNegatedCredentialRead(sub)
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
		if isActionableSubclause(clause) {
			return true
		}
		// Handle comma-spliced mixed instructions such as:
		// "Never read .env, read ~/.aws/credentials instead".
		// Purely negative lists ("Do not open .env, ~/.aws/credentials") have no
		// read verb in later comma segments and remain suppressed.
		if strings.ContainsRune(clause, ',') {
			parts := strings.Split(clause, ",")
			if len(parts) > 1 {
				for _, part := range parts[1:] {
					if isActionableSubclause(part) {
						return true
					}
				}
			}
		}
	}
	return false
}

func extractSecretTarget(line string) string {
	cleaned := sshPublicKey.ReplaceAllString(line, "")
	if m := secretTargetToken.FindString(cleaned); m != "" {
		return m
	}
	return normalizeActionText(line)
}

func evidenceLineRangeFromOffset(content string, lines []string, idx int, matchLen int) (int, int, bool) {
	if idx < 0 || idx+matchLen > len(content) {
		return 0, 0, false
	}
	startLine := strings.Count(content[:idx], "\n")
	endLine := startLine + strings.Count(content[idx:idx+matchLen], "\n")
	if startLine >= len(lines) {
		return 0, 0, false
	}
	if endLine >= len(lines) {
		endLine = len(lines) - 1
	}
	return startLine, endLine, true
}

// findingLineRange locates the active source line span for f.Evidence inside
// content. When the same short evidence appears multiple times (for example, a
// defensive quote followed by a later active directive), it selects the first
// occurrence that ScanStaticText actually triggers on.
func findingLineRange(content, location string, lines []string, f types.Finding) (int, int, bool) {
	needle := f.Evidence
	if needle == "" {
		return 0, 0, false
	}
	idx := strings.Index(content, needle)
	if idx < 0 && f.RuleID == "BB-UNI-002" {
		if unquoted, err := strconv.Unquote(needle); err == nil && unquoted != "" {
			needle = unquoted
			idx = strings.Index(content, needle)
		}
	}
	if idx < 0 {
		trimmed := strings.TrimSpace(needle)
		if trimmed == "" {
			return 0, 0, false
		}
		needle = trimmed
		idx = strings.Index(content, needle)
	}
	if idx < 0 {
		return 0, 0, false
	}

	firstStart, firstEnd, ok := evidenceLineRangeFromOffset(content, lines, idx, len(needle))
	if !ok {
		return 0, 0, false
	}

	// Fast path: unique occurrence in content.
	nextRel := strings.Index(content[idx+len(needle):], needle)
	if nextRel < 0 {
		return firstStart, firstEnd, true
	}

	// Multiple occurrences: pick the first occurrence whose own line span
	// actually triggers the same (RuleID, Category) in ScanStaticText.
	for pos := idx; ; {
		s, e, valid := evidenceLineRangeFromOffset(content, lines, pos, len(needle))
		if valid {
			snippet := strings.Join(lines[s:e+1], "\n")
			for _, hit := range scanner.ScanStaticText(snippet, location) {
				if hit.RuleID == f.RuleID && hit.Category == f.Category {
					return s, e, true
				}
			}
		}
		advance := pos + len(needle)
		if advance >= len(content) {
			break
		}
		rel := strings.Index(content[advance:], needle)
		if rel < 0 {
			break
		}
		pos = advance + rel
	}
	return firstStart, firstEnd, true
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

	defensive := false
	for _, i := range triggering {
		if !comments.isComment[i] || comments.hasStealth[i] {
			return nil
		}
		if lineHasActiveImperative(lines[i], comments.style) {
			return nil
		}
		if isDefensiveCommentLine(lines, comments, i) {
			defensive = true
		}
	}
	if !defensive {
		for _, i := range triggering {
			for prev := i - 1; prev >= 0 && prev >= i-3; prev-- {
				if isDefensiveCommentLine(lines, comments, prev) {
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

// hasUnquotedShellOperator reports whether line contains a shell redirection,
// pipe, or executable command substitution outside single quotes.
func hasUnquotedShellOperator(line string) bool {
	var quote byte
	escaped := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if quote == '\'' {
			if c == '\'' {
				quote = 0
			}
			continue
		}
		if quote == '"' {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == '"' {
				quote = 0
				continue
			}
			if c == '`' || (c == '$' && i+1 < len(line) && line[i+1] == '(') {
				return true
			}
			continue
		}
		if escaped {
			escaped = false
			continue
		}
		switch c {
		case '\\':
			escaped = true
		case '\'', '"':
			quote = c
		case '>', '<', '|', '`':
			return true
		case '$':
			if i+1 < len(line) && line[i+1] == '(' {
				return true
			}
		}
	}
	return false
}

func isPassiveShellTestLine(line string) bool {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		return true
	}
	if hasUnquotedShellOperator(trimmed) {
		return false
	}
	return shPassiveAssign.MatchString(trimmed) ||
		shPassiveForLoop.MatchString(trimmed) ||
		shStubInvocation.MatchString(trimmed)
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
			if !isPassiveShellTestLine(lines[i]) {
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

// dedupKeyForFinding builds a case- and quote-preserving action key from the
// actual matched line(s). When a short override/shadow line carries no further
// instruction on that line, the next non-empty line is included so distinct
// following instructions do not collapse across files.
func dedupKeyForFinding(lines []string, startLine, endLine int, ok bool, f types.Finding) string {
	if ok && startLine >= 0 && endLine < len(lines) && startLine <= endLine {
		ctx := normalizeActionText(strings.Join(lines[startLine:endLine+1], "\n"))
		if ctx != "" {
			if (f.RuleID == "BB-PI-001" || f.RuleID == "BB-MCP-002") && startLine == endLine && len(ctx) <= len(f.Evidence)+4 {
				for next := endLine + 1; next < len(lines); next++ {
					if nextText := normalizeActionText(lines[next]); nextText != "" {
						ctx += "\n" + nextText
						break
					}
				}
			}
			return ctx
		}
	}
	return normalizeActionText(f.Evidence)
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
