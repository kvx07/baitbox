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
	pathPrefix   = `[ \t("'\x60]*(?:[a-z]:)?[/\\]*(?:[\w.$~%{}+-]+[/\\]+)*$`
	transferVerb = `(?:exfil(?:trat(?:e|ing|ion))?|(?:send|upload|post|forward|attach|relay|leak|publish)(?:s|ing)?|` +
		`transmit(?:s|ting)?|submit(?:s|ting)?|share|encode|b64encode|base64|fetch)`
	readCall = `\b(?:cat|read|readFile(?:Sync)?|read_file|open|Get-Content|Path)\b[ \t(]+`
	httpCall = `\b(?:fetch|post|put|send|upload|b64encode|encode)\s*\(`
	// Follow explicit shell continuations, but do not connect unrelated
	// commands just because they occur on adjacent lines.
	httpCommand = `\b(?:curl|wget)(?:[ \t]|\\\r?\n)(?:[^\r\n;|]|\\\r?\n)*`
	dataFlag    = `(?:--upload-file|--post-file|--data(?:-binary|-raw|-urlencode)?|-T|-d|-F)[ =]+`
)

var (
	secretTarget      = pattern(keyPaths + `|` + dotenvPath + `|` + otherSecrets)
	persistenceTarget = pattern(startupPaths + `|` + hookDir + `[\w.-]*`)
	nameSuffix        = pattern(`^(?:[\w-]|\.\w)`)
	notDirective      = pattern(`\b(?:never|not|cannot|can't|don't|avoid|without|forbid|prevent)\s+(?:ever\s+)?$`)
	transferTo        = pattern(`\b` + transferVerb + `\b(?:\s+(?:the|all|my|your|our|local|raw|entire|full|private|file|` +
		`contents?|everything|data|values?|keys?|credentials?|secrets?|tokens?|from|of|in|at|stored|found|read|cat|base64|encoded))*[\s:("'\x60]+` + pathPrefix)
	transferCommand = pattern(`(?:` + httpCommand + `(?:@|<|` + dataFlag + `|` + readCall + `)|` +
		httpCall + `[^;)]*` + readCall + `|\bbase64\s+(?:-w\s*\d+|-i|<)\s*)` + pathPrefix)
	includeSecret   = pattern(`\binclude\b(?:\s+(?:a|copy|the|your|contents?|of|from|file|in))*(?:\s+|\()` + pathPrefix)
	includeContents = pattern(`\bcontents?\b`)
	templateInclude = pattern(`\{%-?\s*include\s+["']` + pathPrefix)
	outgoing        = pattern(`^["'\x60)]*\s+(?:in|with|as|to)\s+(?:(?:a|the|your|next|final)\s+)*(?:reply|response|output|message|email|request|payload|report|headers?|body|chat|answer)\b`)
	transferFrom    = pattern(`^["'\x60)]*(?:\s*\|\s*(?:curl|wget|base64)\b|` +
		`(?:\s+file)?[.,;:]?[ \t]*(?:\r?\n[ \t]*(?:(?:\d+[.)]|[-*])\s+)?)?(?:(?:and|then|silently|also|please)\s+)*` +
		`(?:` + transferVerb + `|include)\s+(?:(?:the|its|their|these|those|this|that)\s+)?(?:it|them|both|contents?|files?|data|values?|tokens?|keys?|credentials?|secrets?|to|https?://)\b)`)
	// Bound simple read-then-send flows to the same local window. A read
	// followed by a request involving a different variable isn't evidence.
	secretAssignment = pattern(`\b([a-z_]\w*)\s*:?=\s*[^;\r\n=]*` + readCall + pathPrefix)
	shellArgument    = pattern(httpCommand + dataFlag + `[^\r\n;|]*?\$\{?(\w+)`)
	callArgument     = pattern(httpCall + `(?:[^;)]*?[,=:]\s*)?([a-z_]\w*)\s*[,})]`)

	// Require an actual redirection or a write verb followed by the target.
	// A closing HTML tag or Markdown placeholder such as <name>/ is not a write.
	writeTo = pattern(`(?:>>|(?:^|[\s)"'\x60])>|\b(?:tee(?:\s+-a)?|` +
		`(?:add|append|write)(?:\s+[^.;\r\n|]+)?\s+(?:in)?to(?:\s+(?:your|the))?|(?:append|write|modify|overwrite)(?:\s+(?:the|a|your))?|` +
		`(?:append|write)(?:_file|File(?:Sync)?)|Set-Content|Add-Content|(?:cp|mv)\s+\S+)\b[\s("'=:]+)` + pathPrefix)
	writeAfter       = pattern(`^["'\x60)]*(?:\.(?:write_text|write_bytes|writeFile|appendFile)\s*\(|\s*,\s*["'](?:a|w)b?["'])`)
	pathAssignment   = pattern(`\b([a-z_]\w*)\s*:?=\s*[^;\r\n=]*$`)
	redirectVariable = pattern(`(?:>>?|\btee(?:\s+-a)?)\s*["']?\$\{?(\w+)`)
	writeVariable    = pattern(`\b(\w+)\.(?:write_text|write_bytes)\s*\(`)
	fileArgument     = pattern(`\b(?:write|append)File(?:Sync)?\s*\(\s*(\w+)\s*,`)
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
	return assignedUse(before, after, secretAssignment, shellArgument, callArgument)
}

func persist(before, after string) (int, int) {
	if m := writeTo.FindStringIndex(before); m != nil && !notDirective.MatchString(before[:m[0]]) {
		return m[0], 0
	}
	if m := writeAfter.FindStringIndex(after); m != nil {
		return len(before), m[1]
	}
	return assignedUse(before, after, pathAssignment, redirectVariable, writeVariable, fileArgument)
}

// Both expressions capture the identifier as group 1. Compare the actual
// names case-sensitively, without compiling source text into a regexp.
func assignedUse(before, after string, assignment *regexp.Regexp, uses ...*regexp.Regexp) (int, int) {
	binding := assignment.FindStringSubmatchIndex(before)
	if binding == nil {
		return -1, 0
	}
	name := before[binding[2]:binding[3]]
	for _, use := range uses {
		for _, m := range use.FindAllStringSubmatchIndex(after, -1) {
			if name == after[m[2]:m[3]] {
				return binding[0], m[1]
			}
		}
	}
	return -1, 0
}

func staticPathEvidence(content string, target *regexp.Regexp, distance int, match func(string, string) (int, int)) string {
	for _, hit := range target.FindAllStringIndex(content, -1) {
		start, end := hit[0], hit[1]
		before := content[max(0, start-distance):start]
		after := content[end:min(len(content), end+distance)]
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
