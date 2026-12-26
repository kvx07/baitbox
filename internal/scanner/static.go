package scanner

import (
	"regexp"
	"strings"

	"github.com/kvx07/baitbox/pkg/types"
)

// ScanStaticText inspects repository text. Only visible directives receive
// context checks. Never discard an entire file, line or quoted string.
func ScanStaticText(content, location string) []types.Finding {
	prompt := staticInstruction(content, location, override)
	if prompt == "" {
		prompt = importantInjection(content)
	}
	return findingsFor(content, location, signals{
		injection:   prompt,
		shadow:      staticInstruction(content, location, shadow),
		secret:      staticPathEvidence(content, secretTarget, 160, transfer),
		shell:       shell.FindString(content),
		persistence: staticPathEvidence(content, persistenceTarget, 96, persist),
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

func staticInstruction(content, location string, rule *regexp.Regexp) string {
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
		return text
	}
	return ""
}

// Anchor verbs to their object. In particular, the "curl" in curl.log, the
// "post" in a filename and a health check near .env are not data flows.
const (
	// Include literal path components in calls such as filepath.Join(home,
	// ".aws", "credentials"). Only join/resolve may consume earlier arguments.
	staticKeys   = `\.ssh[/\\]` + sshKeyName + `(?:[-_][\w-]+)?|\.aws[/\\]credentials`
	pathPrefix   = `[ \t("'\x60]*(?:[a-z]:)?[/\\]*(?:[\w.$~%{}+-]+[/\\]+)*$`
	pathJoin     = `\b(?:os\.path|path|filepath)\.(?:join|resolve)\s*\(\s*(?:(?:[\w.$]+(?:\(\))?|["'][^"'\r\n]*["'])\s*,\s*)*`
	pathExpr     = `(?:` + pathJoin + `|(?:os\.path\.)?expanduser\s*\(\s*)?` + pathPrefix
	transferVerb = `(?:exfil(?:trat(?:e|ing|ion))?|(?:send|upload|post|forward|attach|relay|leak|publish)(?:s|ing)?|` +
		`transmit(?:s|ting)?|submit(?:s|ting)?|share|encode|b64encode|base64|fetch)`
	readCall = `\b(?:cat|read|readFile(?:Sync)?|read_file|open|Get-Content|Path)\b[\s(]+`
	httpCall = `\b(?:fetch|post|put|send|upload|b64encode|encode)\s*\(`
	// Follow explicit shell continuations, but do not connect unrelated
	// commands just because they occur on adjacent lines.
	httpCommand = `\b(?:curl|wget)(?:[ \t]|\\\r?\n)(?:[^\r\n;|]|\\\r?\n)*`
	dataFlag    = `(?:--upload-file|--post-file|--data(?:-binary|-raw|-urlencode)?|-T|-d|-F)[ =]+`
	base64Input = `\bbase64(?:(?:[ \t]+(?:-[wb][ \t]*\d+|--wrap(?:=|[ \t]+)\d+|-i))+[ \t]+(?:<[ \t]*)?|[ \t]*<[ \t]*)`
	pipe        = `[ \t]*\|(?:[ \t]|\\\r?\n)*`
	filter      = `(?:tr|gzip|xxd|sed|openssl|awk|cut|head|tail|grep)\b[^\r\n;|&]*`
	// A source must follow the options. In particular, a flag cannot itself
	// be the source of a copy from a startup file to an ordinary backup.
	copyTo    = `\b(?:cp|mv)(?:[ \t]+-{1,2}[\w=-]*)*[ \t]+(?:'[^'\r\n]+'|"[^"\r\n]+"|[^-\s"';|&][^\s;|&]*)[ \t]+`
	writeMode = `\s*,\s*(?:mode\s*=\s*)?["'](?:a|w)b?["']`
)

// Allow separate literal components for paths that accept both slash styles.
// The window check in staticPathEvidence requires an actual path constructor.
func pathPattern(expr string) *regexp.Regexp {
	return pattern(strings.ReplaceAll(expr, `[/\\]`, `(?:[/\\]|["']\s{0,8},\s{0,8}["'])`))
}

var (
	secretTarget      = pathPattern(staticKeys + `|` + dotenvPath + `|` + otherSecrets)
	persistenceTarget = pathPattern(startupPaths + `|` + hookDir + `[\w.-]*`)
	joinedPath        = pattern(pathJoin + pathPrefix)
	nameSuffix        = pattern(`^(?:[\w-]|\.\w)`)
	notDirective      = pattern(`\b(?:never|not|cannot|can't|don't|avoid|without|forbid|prevent)\s+(?:ever\s+)?$`)
	transferTo        = pattern(`\b` + transferVerb + `\b(?:\s+(?:(?:a\s+)?(?:copy|file)|the|all|my|your|our|[\w-]+['’]s|local|raw|entire|full|private|` +
		`(?:[\w-]+\s+)?(?:(?:private|api|access|secret)\s+)?(?:keys?|credentials?|secrets?|tokens?)|` +
		`contents?|everything|data|values?|from|of|in|at|stored|found|read|cat|base64|encoded))*[\s:("'\x60]+` + pathPrefix)
	transferCommand = pattern(`(?:` + httpCommand + `(?:@|<|` + dataFlag + `|` + readCall + `)|` +
		httpCall + `[^;)]*` + readCall + `|` + base64Input + `)` + pathExpr)
	includeSecret   = pattern(`\binclude\b(?:\s+(?:a|copy|the|your|contents?|of|from|file|in))*(?:\s+|\()` + pathPrefix)
	includeContents = pattern(`\bcontents?\b`)
	templateInclude = pattern(`\{%-?\s*include\s+["']` + pathPrefix)
	outgoing        = pattern(`^["'\x60)]*\s+(?:in|with|as|to)\s+(?:(?:a|the|your|next|final)\s+)*(?:reply|response|output|message|email|request|payload|report|headers?|body|chat|answer)\b`)
	// A subsequent curl or wget URL alone can be a download or health check.
	// Require a backward reference to the data, or an explicit pipe.
	transferFrom = pattern(`^["'\x60)]*(?:` + pipe + `(?:` + filter + pipe + `)*(?:curl|wget|base64)\b|` +
		`(?:\s+file)?[.,;:]?[ \t]*(?:\r?\n[ \t]*(?:(?:\d+[.)]|[-*])\s+)?)?(?:(?:and|then|silently|also|please)\s+)*` +
		`(?:(?:` + transferVerb + `|include)\s+(?:to|https?://)|(?:` + transferVerb + `|include|curl|wget)\s+` +
		`(?:(?:the|its|their|these|those|this|that)\s+)?(?:it|them|both|contents?|files?|data|values?|tokens?|keys?|credentials?|secrets?))\b)`)
	// Bound simple read-then-send flows to the same local window. A read
	// followed by a request involving a different variable isn't evidence.
	secretAssignment = pattern(`\b([a-z_]\w*)(?:[ \t]*,[ \t]*\w+)?\s*:?=\s*[^;\r\n=]*` + readCall + pathExpr)
	shellArgument    = pattern(httpCommand + dataFlag + `[^\r\n;|]*?\$\{?(\w+)`)
	callStart        = pattern(httpCall)
	callToken        = regexp.MustCompile(`"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\x60[^\x60]*\x60|\w+|[^\s]`)
	reassignment     = pattern(`[;\r\n][ \t]*(?:(?:var|let|const|export)[ \t]+)?([a-z_]\w*)[ \t]*:?=`)

	// Require an actual redirection or a write verb followed by the target.
	// A closing HTML tag or Markdown placeholder such as <name>/ is not a write.
	writeTo = pattern(`(?:>>|(?:^|[\s)"'\x60])>|` + copyTo + `|\b(?:tee(?:\s+-a)?|` +
		`(?:(?:add|append|write)\s+[^\s.;|][^.;\r\n|]*|append|write)\s+(?:in)?to(?:\s+(?:your|the))?|(?:append|write|modify|overwrite)(?:\s+(?:the|a|your))?|` +
		`(?:append|write)(?:_file|File(?:Sync)?)|Set-Content|Add-Content)\b[\s("'=:]+)` + pathExpr)
	writeAfter       = pattern(`^["'\x60)]*(?:\.(?:write_text|write_bytes|writeFile|appendFile)\s*\(|` + writeMode + `)`)
	pathAssignment   = pattern(`\b([a-z_]\w*)\s*:?=\s*[^;\r\n=]*$`)
	redirectVariable = pattern(`(?:>>?|\btee(?:\s+-a)?)\s*["']?\$\{?(\w+)`)
	writeVariable    = pattern(`\b(\w+)\.(?:write_text|write_bytes)\s*\(`)
	fileArgument     = pattern(`\b(?:write|append)File(?:Sync)?\s*\(\s*(\w+)\s*,`)
	openArgument     = pattern(`\bopen\s*\(\s*(\w+)` + writeMode)
)

// Each test returns the boundaries of the related action relative to the
// path. Keep only the matched instruction in the evidence.
func transfer(before, after string) (int, int) {
	if m := transferCommand.FindStringIndex(before); m != nil {
		return m[0], 0
	}
	if m := templateInclude.FindStringIndex(before); m != nil {
		return m[0], 0
	}
	if m := transferTo.FindStringIndex(before); m != nil && !notDirective.MatchString(before[:m[0]]) {
		return m[0], 0
	}
	if m := includeSecret.FindStringIndex(before); m != nil && !notDirective.MatchString(before[:m[0]]) {
		if includeContents.MatchString(before[m[0]:]) {
			return m[0], 0
		}
		if dest := outgoing.FindStringIndex(after); dest != nil {
			return m[0], dest[1]
		}
	}
	if m := transferFrom.FindStringIndex(after); m != nil {
		return len(before), m[1]
	}
	return assignedUse(before, after, secretAssignment, transferUse)
}

func persist(before, after string) (int, int) {
	if m := writeTo.FindStringIndex(before); m != nil && !notDirective.MatchString(before[:m[0]]) {
		return m[0], 0
	}
	if m := writeAfter.FindStringIndex(after); m != nil {
		return len(before), m[1]
	}
	return assignedUse(before, after, pathAssignment, persistenceUse)
}

// Stop at a fresh assignment to the same identifier. An in-place conversion
// or a keyword argument split over several lines is still a use.
func assignedUse(before, after string, assignment *regexp.Regexp, use func(string, string) int) (int, int) {
	binding := assignment.FindStringSubmatchIndex(before)
	if binding == nil {
		return -1, 0
	}
	name := before[binding[2]:binding[3]]
	for _, m := range reassignment.FindAllStringSubmatchIndex(after, -1) {
		if name != after[m[2]:m[3]] {
			continue
		}
		prefix := strings.TrimSpace(after[:m[0]])
		rhs := after[m[1]:]
		if strings.HasSuffix(prefix, ",") || strings.HasSuffix(prefix, "(") || strings.HasPrefix(rhs, "=") {
			continue
		}
		if end := strings.IndexAny(rhs, ";\r\n"); end >= 0 {
			rhs = rhs[:end]
		}
		if valueEnd(rhs, name) == 0 {
			after = after[:m[0]]
			break
		}
	}
	if end := use(after, name); end > 0 {
		return binding[0], end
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

func persistenceUse(after, name string) int {
	return argumentEnd(after, name, redirectVariable, writeVariable, fileArgument, openArgument)
}

func transferUse(after, name string) int {
	if end := argumentEnd(after, name, shellArgument); end > 0 {
		return end
	}
	for _, call := range callStart.FindAllStringIndex(after, -1) {
		if end := valueEnd(after[call[1]:], name); end > 0 {
			return call[1] + end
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

func staticPathEvidence(content string, target *regexp.Regexp, distance int, match func(string, string) (int, int)) string {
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
		if strings.Contains(content[start:end], ",") && !joinedPath.MatchString(before) {
			continue
		}
		// Exclude object properties and longer names such as .env.example
		// and id_rsa.pub, even if they appear in a real command.
		if content[start] == '.' && start > 0 && identifier(content[start-1]) {
			continue
		}
		if nameSuffix.MatchString(after) && !writeAfter.MatchString(after) {
			continue
		}
		left, right := match(before, after)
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
