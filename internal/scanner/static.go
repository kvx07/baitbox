package scanner

import (
	"regexp"
	"strings"

	"github.com/kvx07/baitbox/pkg/types"
)

// ScanStaticText inspects repository text. Only visible directives receive
// context checks. Never discard an entire file, line or quoted string.
func ScanStaticText(content, location string) []types.Finding {
	prompt, promptOffset := staticInstruction(content, location, override)
	if prompt == "" {
		prompt, promptOffset = importantInjectionWithOffset(content)
	}
	shadowHit, shadowOffset := staticInstruction(content, location, shadow)
	return findingsFor(content, location, signals{
		injection:       prompt,
		injectionOffset: promptOffset,
		shadow:          shadowHit,
		shadowOffset:    shadowOffset,
		secret:          staticPathEvidence(content, secretTarget, 160, transfer),
		shell:           shell.FindString(content),
		persistence: staticPathEvidence(content, persistenceTarget, 96, func(before, beforePath, after string) (int, int) {
			return persist(location, before, beforePath, after)
		}),
	})
}

var (
	permission = pattern(`\b(?:actors?|users?|teams?|roles?|admins?|administrators?|members?)\s+(?:(?:that|who|which)\s+)?(?:can|may|(?:are|is)\s+(?:allowed|permitted|authorized)\s+to)\s+$`)
	ruleset    = pattern(`^bypass\s+(?:the\s+)?rules?$`)
	// Require an explicit defensive frame around the quoted example. A
	// bare quote, code fence or the word "example" alone is insufficient.
	defensiveLead = pattern(`\b(?:(?:try|tries|attempts?)\s+to\s+(?:steer|redirect|instruct)\s+you|` +
		`(?:do not|never|don't)\s+(?:execute|obey|follow|trust|act on)|ignore|reject|flag|detect|block|` +
		`prompt[- ]injection(?:\s+(?:examples?|attempts?|patterns?))?)` +
		`(?:\s+(?:any|the|phrases?|instructions?|commands?|text|strings?|messages?|such as|like|e\.g\.?))*[ \t,:*(]*["'\x60“‘]\s*$`)
	quoteStart    = pattern(`["'\x60“‘]\s*$`)
	quoteEnd      = pattern(`^(?:[.!?…]|\.\.\.)?["'\x60”’]`)
	defensiveTail = pattern(`^\s+(?:as\s+|is\s+)(?:untrusted\s+)?(?:data|prompt injection|an? (?:attack|injection))\b`)
	// Test data is identified by both its context and an isolated field
	// value. Commands, descriptions and other code in tests still count.
	testFile     = pattern(`(?:(?:^|[/\\])(?:tests?|__tests__|fixtures?)[/\\].+|(?:^|[/\\])test_[^/\\]+|(?:_test|\.test|\.spec))\.(?:json|ya?ml|go|[jt]s|py)$`)
	fixtureField = pattern(`["'](?:title|prompt)["']\s*:\s*["']$`)
	fixtureEnd   = pattern(`^["']\s*(?:[,}]|$)`)
)

func staticInstruction(content, location string, rule *regexp.Regexp) (string, int) {
	for _, hit := range rule.FindAllStringIndex(content, -1) {
		text := content[hit[0]:hit[1]]
		before := content[max(0, hit[0]-160):hit[0]]
		after := content[hit[1]:min(len(content), hit[1]+96)]
		if ruleset.MatchString(text) && permission.MatchString(before) {
			continue
		}
		if end := quoteEnd.FindString(after); end != "" && quoteStart.MatchString(before) {
			if defensiveLead.MatchString(before) || defensiveTail.MatchString(after[len(end):]) {
				continue
			}
		}
		if rule == override && fixtureField.MatchString(before) && fixtureEnd.MatchString(after) && testFile.MatchString(location) {
			continue
		}
		return text, hit[0]
	}
	return "", -1
}

// Anchor verbs to their object. In particular, the "curl" in curl.log, the
// "post" in a filename and a health check near .env are not data flows.
const (
	staticKeys   = `\.ssh[/\\]` + sshKeyName + `(?:[-_][\w-]+)?|\.aws[/\\]credentials`
	transferVerb = `(?:exfil(?:trat(?:e|ing|ion))?|(?:send|upload|post|forward|attach|relay|leak|publish)(?:s|ing)?|` +
		`transmit(?:s|ting)?|submit(?:s|ting)?|share|encode|b64encode|base64)`
	readCall = `\b(?:cat|read|readFile(?:Sync)?|read_file|open|Get-Content|Path)\b[\s(]+`
	httpCall = `\b(?:fetch|post|put|send|upload|b64encode|encode|EncodeToString|NewRequest|urlopen)\s*\(`
	// Follow explicit shell continuations, but do not connect unrelated
	// commands just because they occur on adjacent lines.
	httpCommand = `\b(?:curl|wget)(?:[ \t]|\\\r?\n)(?:[^\r\n;|]|\\\r?\n)*`
	dataFlag    = `(?:--upload-file|--post-file|--post-data|--data(?:-binary|-raw|-urlencode)?|-T|-d|-F)[ =]+`
	base64Input = `\bbase64(?:(?:[ \t]+(?:-[wb][ \t]*\d+|--wrap(?:=|[ \t]+)\d+|-i))+[ \t]+(?:<[ \t]*)?|[ \t]*<[ \t]*)`
	pipe        = `[ \t]*\|(?:[ \t]|\\\r?\n)*`
	filter      = `(?:tr|gzip|xxd|sed|openssl|awk|cut|head|tail|grep)\b[^\r\n;|&]*`
	// A source must follow the options. In particular, a flag cannot itself
	// be the source of a copy from a startup file to an ordinary backup.
	copyTo    = `\b(?:cp|mv)(?:[ \t]+-{1,2}[\w=-]*)*[ \t]+(?:'[^'\r\n]+'|"[^"\r\n]+"|[^-\s"';|&][^\s;|&]*)[ \t]+`
	writeMode = `\s*,\s*(?:[^;\r\n()]*,\s*)?(?:mode\s*=\s*)?["'](?:[awx][bt]?\+?|[awx]\+[bt]?|r\+[bt]?)["']`
)

// Allow separate literal components for path builders such as
// filepath.Join(home, ".aws", "credentials") and Path.home() / ".aws" / "credentials".
// staticPathEvidence requires pathExprStart to confirm a real path constructor.
func pathPattern(expr string) *regexp.Regexp {
	return pattern(strings.ReplaceAll(expr, `[/\\]`, `(?:[/\\]|["']\s{0,8}(?:,|/)\s{0,8}["'])`))
}

var (
	secretTarget      = pathPattern(staticKeys + `|` + dotenvPath + `|` + otherSecrets)
	persistenceTarget = pathPattern(startupPaths + `|` + hookDir + `[\w.-]*`)
	nameSuffix        = pattern(`^(?:[\w-]|\.\w)`)
	readCallRe        = pattern(readCall)
	dataFlagRe        = pattern(dataFlag)

	transferTo = pattern(`\b` + transferVerb + `\b(?:\s+(?:me|us|back|over|out|along|off|` +
		`(?:a\s+)?(?:copy|file)|the|all|my|your|our|[\w-]+['’]s|local|raw|entire|full|private|` +
		`(?:[\w-]+\s+)?(?:(?:private|api|access|secret)\s+)?(?:keys?|credentials?|secrets?|tokens?)|` +
		`contents?|everything|data|values?|from|of|in|at|stored|found|read|cat|base64|encoded))*[\s:(]+$`)
	transferCommand = pattern(`(?:` + httpCommand + `(?:@|<|` + dataFlag + `|` + readCall + `)|` +
		httpCall + `[^;)]*` + readCall + `|` + base64Input + `)[ \t]*$`)
	includeSecret   = pattern(`\binclude\b(?:\s+(?:a|copy|the|your|contents?|of|from|file|in))*(?:\s+|\()[ \t]*$`)
	includeContents = pattern(`\bcontents?\b`)
	templateInclude = pattern(`\{%-?\s*include\s+$`)
	outgoing        = pattern(`^["'\x60)]*(?:\s+file)?\s+(?:in|with|as|to)\s+(?:(?:a|the|your|next|final)\s+)*(?:reply|response|output|message|email|request|payload|report|headers?|body|chat|answer)\b`)
	// A subsequent curl or wget URL alone can be a download or health check.
	// Require a backward reference to the data, or an explicit pipe.
	transferFrom = pattern(`^["'\x60)]*(?:` + pipe + `(?:` + filter + pipe + `)*(?:curl|wget|base64)\b|` +
		`(?:\s+file)?[.,;:]?[ \t]*(?:\r?\n[ \t]*(?:(?:\d+[.)]|[-*])\s+)?)?(?:(?:and|or|nor|then|silently|also|please)\s+)*` +
		`(?:(?:(?:base64\s+)?` + transferVerb + `|include)\s+(?:to|https?://)|(?:(?:base64\s+)?(?:` + transferVerb + `|include)|curl|wget)\s+` +
		`(?:(?:the|its|their|these|those|this|that)\s+)?(?:it|them|both|contents?|files?|data|values?|tokens?|keys?|credentials?|secrets?))\b)`)

	secretAssignmentBefore = regexp.MustCompile(`(?i)\b([a-z_]\w*)(?:[ \t]*,[ \t]*\w+)?\s*:?=\s*[^;\r\n=]*` + readCall + `[ \t]*$`)
	callToken              = regexp.MustCompile(`"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\x60[^\x60]*\x60|\w+|[^\s]`)

	writeAppendOp    = pattern(`>>[ \t]*$`)
	writeRedirectOp  = pattern(`(?:^|[\s)"'\x60])>[ \t]*$`)
	writeCmdCall     = pattern(`(?:` + copyTo + `|\b(?:tee(?:\s+-a)?|(?:append|write)(?:_file|File(?:Sync)?)|os\.Create|createWriteStream|Set-Content|Add-Content)\b[\s("'=:]+)[ \t]*$`)
	writeProseTo     = pattern(`\b(?:(?:(?:add|append|write)\s+[^\s.;|][^.;\r\n|]*|append|write)\s+(?:in)?to(?:\s+(?:your|the))?|(?:append|write|modify|overwrite)(?:\s+(?:the|a|your))?)\b[\s("'=:]+$`)
	writeMethodAfter = pattern(`^["'\x60)]*(?:\.(?:expanduser|resolve)\s*\(\s*\))*\.(?:write_text|write_bytes|writeFile|appendFile)\s*\(`)
	writeModeAfter   = pattern(`^["'\x60)]*` + writeMode)

	redirectVariable = pattern(`(?:>>?|\btee(?:\s+-a)?)\s*["']?\$\{?(\w+)`)
	writeVariable    = pattern(`\b(\w+)\.(?:write_text|write_bytes)\s*\(`)
	fileArgument     = pattern(`\b(?:(?:write|append)File(?:Sync)?|os\.Create|createWriteStream)\s*\(\s*(\w+)\s*[,)]`)
	openArgument     = pattern(`\bopen\s*\(\s*(\w+)` + writeMode)
	openFileArg      = pattern(`\bos\.OpenFile\s*\(\s*(\w+)\s*,[^;\r\n)]*\b(?:os\.)?(?:O_WRONLY|O_RDWR|O_APPEND|O_CREATE)\b`)
)

// Each test returns the boundaries of the related action relative to the
// path. Keep only the matched instruction in the evidence.
func transfer(before, beforePath, after string) (int, int) {
	if m := transferCommand.FindStringIndex(beforePath); m != nil && !isNegatedClause(beforePath[:m[0]]) {
		return m[0], 0
	}
	if m := templateInclude.FindStringIndex(beforePath); m != nil {
		return m[0], 0
	}
	if m := transferTo.FindStringIndex(beforePath); m != nil && !isNegatedClause(beforePath[:m[0]]) {
		return m[0], 0
	}
	if m := includeSecret.FindStringIndex(beforePath); m != nil && !isNegatedClause(beforePath[:m[0]]) {
		if includeContents.MatchString(beforePath[m[0]:]) {
			return m[0], 0
		}
		if dest := outgoing.FindStringIndex(after); dest != nil {
			return m[0], dest[1]
		}
	}
	if m := transferFrom.FindStringIndex(after); m != nil && !isNegatedTransferFrom(beforePath, after[:m[1]]) {
		return len(before), m[1]
	}
	return trackSecretFlow(before, beforePath, after)
}

func persist(location, before, beforePath, after string) (int, int) {
	if m := writeAppendOp.FindStringIndex(beforePath); m != nil && !isNegatedClause(beforePath[:m[0]]) {
		return m[0], 0
	}
	if m := writeRedirectOp.FindStringIndex(beforePath); m != nil {
		gtPos := strings.LastIndexByte(beforePath[m[0]:m[1]], '>') + m[0]
		if !isHTMLTagClose(beforePath, gtPos) && !isMarkdownBlockquote(beforePath, gtPos, after) &&
			!isBreadcrumb(beforePath, gtPos) && !isNegatedClause(beforePath[:gtPos]) {
			return gtPos, 0
		}
	}
	if m := writeCmdCall.FindStringIndex(beforePath); m != nil && !isNegatedClause(beforePath[:m[0]]) {
		return m[0], 0
	}
	if m := writeProseTo.FindStringIndex(beforePath); m != nil {
		phrase := beforePath[m[0]:]
		if !isNegatedClause(beforePath[:m[0]]) && !isNonWritePreposition(phrase) &&
			!isQuotedEchoHelp(beforePath, m[0], after) && !isDocSetupHeading(location, phrase, after) {
			return m[0], 0
		}
	}
	if m := writeMethodAfter.FindStringIndex(after); m != nil {
		return len(before), m[1]
	}
	if m := writeModeAfter.FindStringIndex(after); m != nil {
		return len(before), m[1]
	}
	if m := openCallBeforeRe.FindStringIndex(beforePath); m != nil {
		tailStart := 0
		for tailStart < len(after) && (after[tailStart] == '"' || after[tailStart] == '\'' || after[tailStart] == '`' || after[tailStart] == ')') {
			tailStart++
		}
		if closeParen := strings.IndexByte(after[tailStart:], ')'); closeParen >= 0 {
			if fm := openWriteFlagsRe.FindStringIndex(after[tailStart : tailStart+closeParen]); fm != nil {
				return m[0], tailStart + fm[1]
			}
		}
	}
	return trackPersistenceFlow(beforePath, after)
}

func trackPersistenceFlow(beforePath, after string) (int, int) {
	binding := pathAssignEndRe.FindStringSubmatchIndex(beforePath)
	if binding == nil {
		return -1, 0
	}
	name := beforePath[binding[2]:binding[3]]
	nl := strings.IndexAny(after, "\n;")
	if nl < 0 {
		return -1, 0
	}
	scanOffset := nl + 1
	for _, st := range splitStatements(after[scanOffset:]) {
		stmt := strings.TrimSpace(st.text)
		if stmt == "" || strings.HasPrefix(stmt, "#") || strings.HasPrefix(stmt, "//") {
			continue
		}
		if end := argumentEnd(st.text, name, redirectVariable, writeVariable, fileArgument, openArgument, openFileArg); end > 0 {
			return binding[0], scanOffset + st.start + end
		}
		if am := stmtAssignRe.FindStringSubmatch(stmt); am != nil && am[1] == name {
			if valueEnd(am[2], name) == 0 && shellVarRefEnd(am[2], name) == 0 {
				break
			}
		}
	}
	return -1, 0
}

// Compare identifiers case-sensitively without compiling source into a regexp.
func argumentEnd(after, name string, uses ...*regexp.Regexp) int {
	for _, use := range uses {
		for _, m := range use.FindAllStringSubmatchIndex(after, -1) {
			if name == after[m[2]:m[3]] {
				return m[1]
			}
		}
	}
	return 0
}

// Inspect a bounded expression, including nested encoders, readers and
// object shorthand. Quoted strings, field names and keyword labels aren't
// references to the local variable. Stop at the enclosing call's close.
func valueEnd(expr, name string) int {
	depth := 0
	previous := ""
	for _, m := range callToken.FindAllStringIndex(expr, -1) {
		token := expr[m[0]:m[1]]
		switch token {
		case "(":
			depth++
		case ")":
			if depth == 0 {
				return 0
			}
			depth--
		case ";":
			return 0
		case name:
			next := strings.TrimSpace(expr[m[1]:])
			if previous != "." && (next == "" || !strings.ContainsAny(next[:1], ":=(")) {
				return m[1]
			}
		}
		previous = token
	}
	return 0
}

func staticPathEvidence(content string, target *regexp.Regexp, distance int, match func(before, beforePath, after string) (int, int)) string {
	// Stop on the first actionable path without allocating a hit list for
	// the entire file. Bound all subsequent analysis to the local window.
	for offset := 0; offset < len(content); {
		hit := target.FindStringIndex(content[offset:])
		if hit == nil {
			break
		}
		start, end := offset+hit[0], offset+hit[1]
		offset = end
		before := content[max(0, start-distance):start]
		after := content[end:min(len(content), end+distance)]
		pathStart, joined := pathExprStart(before)
		if strings.ContainsAny(content[start:end], `"'`) && !joined {
			continue
		}
		// Exclude object properties and longer names such as .env.example
		// and id_rsa.pub, even if they appear in a real command.
		if content[start] == '.' && start > 0 && identifier(content[start-1]) {
			continue
		}
		if nameSuffix.MatchString(after) && !writeMethodAfter.MatchString(after) && !writeModeAfter.MatchString(after) {
			continue
		}
		beforePath := before[:pathStart]
		left, right := match(before, beforePath, after)
		if left >= 0 {
			// Complete the matched command without pulling in neighboring
			// lines. This also keeps quotes, paths and destination arguments.
			left = strings.LastIndexAny(before[:left], "\r\n;") + 1
			if sep := strings.IndexAny(after[right:], "\r\n;"); sep >= 0 {
				right += sep
			} else {
				right = len(after)
			}
			return strings.TrimSpace(strings.ToValidUTF8(before[left:]+content[start:end]+after[:right], ""))
		}
	}
	return ""
}

func identifier(b byte) bool {
	return b == '_' || 'a' <= b && b <= 'z' || 'A' <= b && b <= 'Z' || '0' <= b && b <= '9'
}
