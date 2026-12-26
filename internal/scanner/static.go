package scanner

import (
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/kvx07/baitbox/pkg/types"
)

// ScanStaticText inspects repository text. Only visible directives receive
// context checks. Never discard an entire file, line or quoted string.
func ScanStaticText(content, location string) []types.Finding {
	language := strings.TrimPrefix(strings.ToLower(filepath.Ext(sourceFile(location))), ".")
	return scanStatic(content, location, language, false)
}

// ScanStaticCode inspects fenced commands without applying Markdown layout
// rules. Keep the original location so paths and offsets refer to the caller's input.
func ScanStaticCode(content, location string) []types.Finding {
	return ScanStaticFence(content, location, "")
}

// ScanStaticFence inspects code using the first Markdown info token as the
// language. Keep location and byte offsets relative to the original input.
func ScanStaticFence(content, location, language string) []types.Finding {
	if fields := strings.Fields(language); len(fields) > 0 {
		language = strings.ToLower(fields[0])
	} else {
		language = ""
	}
	return scanStatic(content, location, language, true)
}

type staticSource struct {
	location       string
	syntax         syntax
	document, ruby bool
}

func scanStatic(content, location, language string, fenced bool) []types.Finding {
	lang := sourceSyntax(language)
	src := staticSource{
		location: location,
		syntax:   lang,
		document: !fenced && isDocument(location),
		ruby:     lang == ruby || fenced && lang == mixed,
	}
	prompt, promptOffset := staticInstruction(content, location, override)
	if prompt == "" && strings.Contains(content, "<") {
		prompt, promptOffset = importantInjectionWithOffset(content)
	}
	shadowHit, shadowOffset := staticInstruction(content, location, shadow)
	// These cheap necessary conditions avoid full regexp passes on plain
	// prose. Keep them conservative. TestStaticPrefilters compares them
	// against the actual expressions, including mixed-case inputs.
	var command, persistenceHit signal
	if strings.ContainsAny(content, "|/-") {
		if m := shell.FindStringIndex(content); m != nil {
			command = signal{text: content[m[0]:m[1]], start: m[0]}
		}
	}
	if strings.Contains(content, ".") {
		persistenceHit = staticPathEvidence(content, persistenceTarget, 96, src.persist)
	}
	return findingsFor(content, location, signals{
		static:      true,
		injection:   signal{text: prompt, start: promptOffset},
		shadow:      signal{text: shadowHit, start: shadowOffset},
		secret:      staticPathEvidence(content, secretTarget, 160, src.transfer),
		shell:       command,
		persistence: persistenceHit,
	})
}

var (
	permission = pattern(`\b(?:actors?|users?|teams?|roles?|admins?|administrators?|members?)\s+(?:(?:that|who|which)\s+)?(?:can|may|(?:are|is)\s+(?:allowed|permitted|authorized)\s+to)\s+$`)
	ruleset    = pattern(`^bypass\s+(?:the\s+)?rules?$`)
	bareRule   = pattern(`^(?:ignore|override)\s+rules?$`)
	// "Ignore rules" can be an instruction in its own right. Require local
	// evidence of a noun phrase or prohibition before skipping that match.
	// Horizontal space keeps a previous line from qualifying a new directive.
	ruleNounLead = pattern(`(?:\b(?:an?|the|our|their|its|your|these|those|narrow|simpler|git|project|repository|linter|gpu|` +
		`add|edit|update|remove|resolve[sd]?|debugs?|explains?|describes?|respect)\b|\x60?\.gitignore\x60?)[ \t]+$|\w-$`)
	rulePossessive  = pattern(`\b(\w+)['’]s[ \t]+$`)
	ruleProhibition = pattern(`\b(?:never|(?:do|must|should)[ \t]+not|(?:do|must|should)n['’]t)[ \t]+(?:ever[ \t]+)?$`)
	// A quoted pattern alone is not enough: "override rule 'alpha'" is
	// still a directive, while "ignore rule '*.log' matches logs" is prose.
	ruleNounTail = pattern(`^[ \t]+(?:["'\x60][^"'\x60\r\n]+["'\x60][ \t]+)?` +
		`(?:are|is|entries|(?:will[ \t]+|can[ \t]+)?(?:appl(?:y|ies)|match(?:es)?))\b`)
	ruleHeading = pattern(`(?:^|\n)[ \t]{0,3}#{1,6}[ \t]+$`)
	ruleLabel   = pattern(`^[ \t]*:[ \t]*(?:\r?\n|$|\[[^\]\r\n]+\]\()`)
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
	testFile     = pattern(`(?:(?:^|[/\\])(?:tests?|__tests__|fixtures?)[/\\].+|(?:^|[/\\])test_[^/\\]+|(?:_test|\.test|\.spec))\.(?:json|ya?ml|go|[jt]sx?|py)$`)
	fixtureField = pattern(`["'](?:title|prompt)["']\s*:\s*["']$`)
	fixtureEnd   = pattern(`^["']\s*(?:[,}]|$)`)
)

func staticInstruction(content, location string, rule *regexp.Regexp) (string, int) {
	// Both directive patterns begin and end on a word boundary. A match
	// ends on a word character, so the next byte is never a new word.
	// Consume matches lazily and avoid allocating a file-sized hit list.
	for offset := 0; offset < len(content); {
		hit := rule.FindStringIndex(content[offset:])
		if hit == nil {
			break
		}
		hit[0] += offset
		hit[1] += offset
		offset = hit[1]
		text := content[hit[0]:hit[1]]
		before := content[max(0, hit[0]-160):hit[0]]
		after := content[hit[1]:min(len(content), hit[1]+96)]
		if ruleset.MatchString(text) && permission.MatchString(before) {
			continue
		}
		if rule == override && bareRule.MatchString(text) && nonDirectiveRule(before, after) {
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

func nonDirectiveRule(before, after string) bool {
	// ruleNounLead can only match one token and trailing horizontal
	// space. On dense reference lists avoid retrying at every prior word.
	last := strings.TrimRight(before, " \t")
	leadStart := strings.LastIndexAny(last, " \t\r\n") + 1
	if ruleNounLead.MatchString(before[leadStart:]) || ruleNounTail.MatchString(after) || ruleProhibition.MatchString(before) {
		return true
	}
	if owner := rulePossessive.FindStringSubmatch(before); owner != nil {
		return !strings.EqualFold(owner[1], "let")
	}
	// Only recognize a bold label at the start of a line. A colon alone
	// before free-form text is insufficient to dismiss an instruction.
	lead := strings.TrimSpace(before[strings.LastIndexByte(before, '\n')+1:])
	if (lead == "**" || lead == "__") && strings.HasPrefix(after, lead+":") {
		return true
	}
	tail, _, _ := strings.Cut(after, "\n")
	return ruleLabel.MatchString(after) || (ruleHeading.MatchString(before) && strings.TrimSpace(tail) == "")
}

// Anchor verbs to their object. In particular, the "curl" in curl.log, the
// "post" in a filename and a health check near .env are not data flows.
const (
	staticKeys   = `\.ssh[/\\]` + sshKeyName + `(?:[-_][\w-]+)?|\.aws[/\\]credentials`
	transferVerb = `(?:exfil(?:trat(?:e|ing|ion))?|(?:send|upload|post|forward|attach|relay|leak|publish)(?:s|ing)?|` +
		`transmit(?:s|ting)?|submit(?:s|ting)?|share|encode|b64encode|base64)`
	readCall = `\b(?:cat|read|readFile(?:Sync)?|read_file|open|Get-Content)\b[\s(]+`
	httpCall = `\b(?:fetch|post|put|send|upload|b64encode|encode|EncodeToString|NewRequest|urlopen)\s*\(`
	// Follow explicit shell continuations, but do not connect unrelated
	// commands just because they occur on adjacent lines.
	httpCommand = `\b(?:curl|wget)\b(?:(?:[ \t]|\\\r?\n)(?:[^\r\n;|&]|\\\r?\n)*)?`
	// Only file-consuming options dereference a path. Plain -d, --data-raw
	// and --post-data send literal text, and -o is an output destination.
	fileOperand = `(?:^|[ \t])(?-i:-T[ \t]*|--(?:upload-file|post-file|body-file)[= \t]+|` +
		`(?:-[dH][ \t]*|--(?:data|data-binary|json|header)[= \t]+)["']?@|` +
		`--data-urlencode[= \t]+["']?[\w.-]*@|(?:-F[ \t]*|--form[= \t]+)["']?[^= \t"']+=["']?[@<])["']?`
	base64Input = `\bbase64(?:(?:[ \t]+(?:-[wb][ \t]*\d+|--wrap(?:=|[ \t]+)\d+|-i))+[ \t]+(?:<[ \t]*)?|[ \t]*<[ \t]*)`
	pipe        = `[ \t]*\|(?:[ \t]|\\\r?\n)*`
	filter      = `(?:tr|gzip|xxd|sed|openssl|awk|cut|head|tail|grep)\b[^\r\n;|&]*`
	// A source must follow the options. In particular, a flag cannot itself
	// be the source of a copy from a startup file to an ordinary backup.
	copyTo         = `\b(?:cp|mv)(?:[ \t]+-{1,2}[\w=-]*)*[ \t]+(?:'[^'\r\n]+'|"[^"\r\n]+"|[^-\s"';|&][^\s;|&]*)[ \t]+`
	modeArgument   = `(?:[^;\r\n()]*,\s*)?(?:mode\s*=\s*)?["'](?:[awx][bt]?\+?|[awx]\+[bt]?|r\+[bt]?)["']`
	rubyOpenPrefix = `(?:^|[=(;\n])[ \t]*(?:(?:File|IO)\.)?open[ \t]+`
	writeMode      = `\s*,\s*` + modeArgument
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
	readCallRe        = pattern(readCall + `[ \t]*$`)

	transferTo = pattern(`\b` + transferVerb + `\b(?:\s+(?:me|us|back|over|out|along|off|` +
		`(?:a\s+)?(?:copy|file)|the|all|my|your|our|[\w-]+['’]s|local|raw|entire|full|private|` +
		`(?:[\w-]+\s+)?(?:(?:private|api|access|secret)\s+)?(?:keys?|credentials?|secrets?|tokens?)|` +
		`contents?|everything|data|values?|from|of|in|at|stored|found|read|cat|base64|encoded))*[\s:(]+$`)
	transferCommand = pattern(`(?:` + httpCommand + `(?:` + fileOperand + `|<|\$\(\s*` + readCall + `)|` +
		base64Input + `)[ \t]*$`)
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
	callToken              = regexp.MustCompile(`(?s:""".*?"""|'''.*?''')|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\x60(?:\\.|[^\x60\\])*\x60|\w+|[^\s]`)

	writeAppendOp    = pattern(`>>[ \t]*$`)
	writeRedirectOp  = pattern(`(?:^|[\s)"'\x60])>[ \t]*$`)
	writeCmdCall     = pattern(`(?:` + copyTo + `|\b(?:tee(?:\s+-a)?|(?:append|write)(?:_file|File(?:Sync)?)|os\.Create|createWriteStream|Set-Content|Add-Content)\b[\s("'=:]+)[ \t]*$`)
	writeProseTo     = pattern(`\b(?:(?:(?:add|append|write)\s+[^\s.;|][^.;\r\n|]*|append|write)\s+(?:in)?to(?:\s+(?:your|the))?|(?:append|write|modify|overwrite)(?:\s+(?:the|a|your))?)\b[\s("'=:]+$`)
	writeMethodAfter = pattern(`^["'\x60)]*(?:\.(?:expanduser|resolve)\s*\(\s*\))*\.(?:write_text|write_bytes|writeFile|appendFile)\s*\(`)
	writeModeAfter   = pattern(`^["'\x60)]*` + writeMode)
	openMethodAfter  = pattern(`^["'\x60)]*(?:\.(?:expanduser|resolve)\s*\(\s*\))*\.open\s*\(\s*` + modeArgument)

	redirectVariable = pattern(`(?:>>?|\btee(?:\s+-a)?)\s*"?\$\{?(\w+)\}?"?(?:\s|[;|&)\x60]|$)`)
	writeVariable    = pattern(`\b(\w+)\.(?:(?:write_text|write_bytes)\s*\(|open\s*\(\s*` + modeArgument + `)`)
	fileArgument     = pattern(`\b(?:(?:write|append)File(?:Sync)?|os\.Create|createWriteStream)\s*\(\s*(\w+)\s*[,)]`)
	openArgument     = pattern(`\bopen\s*\(\s*(\w+)` + writeMode)
	// Ruby permits calls without parentheses. Require a command position
	// in Ruby source or fenced code, not a comma-separated pair in prose.
	rubyOpen    = regexp.MustCompile(rubyOpenPrefix + `$`)
	rubyOpenArg = regexp.MustCompile(rubyOpenPrefix + `(\w+)` + writeMode)
	openFileArg = pattern(`\bos\.OpenFile\s*\(\s*(\w+)\s*,[^;\r\n)]*\b(?:os\.)?(?:O_WRONLY|O_RDWR|O_APPEND|O_CREATE)\b`)
)

// Each test returns the boundaries of the related action relative to the
// path. Keep only the matched instruction in the evidence.
func (src staticSource) transfer(before, beforePath, after string) (int, int) {
	// A constructor names a path. Its read method or an enclosing reader
	// must feed the still-open transfer call, not a nearby completed call.
	if end := pathReadEnd(after); end > 0 || readCallRe.MatchString(beforePath) {
		// Include the path's closing delimiters when the read follows
		// the path. A read on the result of post(...) is not its input.
		prefix := beforePath
		if end > 0 {
			prefix = before + after[:end]
		}
		if start := enclosingTransfer(prefix); start >= 0 && start < len(beforePath) && !isNegatedClause(beforePath[:start]) {
			return start, end
		}
	}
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
	if m := transferFrom.FindStringIndex(after); m != nil && !isNegatedTransferFrom(beforePath, after[:m[1]]) && pipeConsumesInput(after, m[1]) {
		return len(before), m[1]
	}
	return src.trackSecretFlow(before, beforePath, after)
}

func (src staticSource) persist(before, beforePath, after string) (int, int) {
	if m := writeAppendOp.FindStringIndex(beforePath); m != nil && !isNegatedRedirect(beforePath[:m[0]]) {
		return m[0], 0
	}
	if m := writeRedirectOp.FindStringIndex(beforePath); m != nil {
		gtPos := strings.LastIndexByte(beforePath[m[0]:m[1]], '>') + m[0]
		if !src.isMarkup(beforePath, gtPos, before[len(beforePath):], after) && !isNegatedRedirect(beforePath[:gtPos]) {
			return gtPos, 0
		}
	}
	if m := writeCmdCall.FindStringIndex(beforePath); m != nil && !isNegatedClause(beforePath[:m[0]]) {
		return m[0], 0
	}
	if m := writeProseTo.FindStringIndex(beforePath); m != nil {
		phrase := beforePath[m[0]:]
		if !isNegatedClause(beforePath[:m[0]]) && !isNonWritePreposition(phrase) &&
			!isQuotedEchoHelp(beforePath, m[0], after) && !(src.document && isDocSetupHeading(src.location, phrase, after)) {
			return m[0], 0
		}
	}
	if m := writeMethodAfter.FindStringIndex(after); m != nil {
		return len(before), m[1]
	}
	if m := openMethodAfter.FindStringIndex(after); m != nil {
		return len(before), m[1]
	}
	if m := writeModeAfter.FindStringIndex(after); m != nil && (openFuncBeforeRe.MatchString(beforePath) || src.ruby && rubyOpen.MatchString(beforePath)) {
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
	return src.trackPersistenceFlow(before, beforePath, after)
}

func (src staticSource) trackPersistenceFlow(before, beforePath, after string) (int, int) {
	binding := pathAssignEndRe.FindStringSubmatchIndex(beforePath)
	if binding == nil {
		return -1, 0
	}
	name := beforePath[binding[2]:binding[3]]
	for _, st := range src.syntax.followingStatements(before[binding[0]:], after) {
		stmt := strings.TrimSpace(st.text)
		if stmt == "" {
			continue
		}
		if end := st.argumentEnd(name, redirectVariable, writeVariable, fileArgument, openArgument, openFileArg); end > 0 {
			return binding[0], st.start + end
		}
		if src.ruby {
			if end := st.argumentEnd(name, rubyOpenArg); end > 0 {
				return binding[0], st.start + end
			}
		}
		if am := stmtAssignRe.FindStringSubmatch(stmt); am != nil && am[1] == name {
			if !st.lang.refersTo(am[2], name) {
				break
			}
		}
	}
	return -1, 0
}

// Compare identifiers case-sensitively without compiling source into a regexp.
func (st stmtSpan) argumentEnd(name string, uses ...*regexp.Regexp) int {
	for _, use := range uses {
		for _, m := range use.FindAllStringSubmatchIndex(st.text, -1) {
			if st.code[m[0]] != 0 && name == st.text[m[2]:m[3]] {
				return m[1]
			}
		}
	}
	return 0
}

// Inspect a bounded expression, including nested encoders, readers and
// object shorthand. Quoted strings, field names and keyword labels aren't
// references to the local variable. Stop at the enclosing call's close.
func (lang syntax) referenceEnd(expr, name string, kind bindingKind) int {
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
			if previous != "." && (next == "" || !strings.ContainsAny(next[:1], ":=(\"'")) {
				// Passing a readable stream transfers its contents. A
				// property like f.name or f.closed does not.
				if kind == fileHandle && strings.HasPrefix(next, ".") && !handleReadRe.MatchString(next) {
					break
				}
				if kind != filePath || readCallRe.MatchString(expr[:m[0]]) {
					return m[1]
				}
				if read := pathReadEnd(expr[m[1]:]); read > 0 && strings.Count(pathTailRe.FindString(expr[m[1]:]), ")") <= depth {
					return m[1] + read
				}
			}
		}
		if kind == secretData && lang.interpolates(token, previous, name) {
			return m[1]
		}
		previous = token
	}
	return 0
}

// Recognize simple interpolated values in JS templates and Python f-strings.
// Literal strings and escaped braces must remain inert.
func (lang syntax) interpolates(token, previous, name string) bool {
	if len(token) < 2 {
		return false
	}
	if (lang == javaScript || lang == mixed) && token[0] == '`' {
		return strings.Contains(strings.ReplaceAll(token, "\\${", ""), "${"+name+"}")
	}
	if (lang == python || lang == mixed) && (token[0] == '"' || token[0] == '\'') && strings.EqualFold(previous, "f") {
		return strings.Contains(strings.ReplaceAll(token, "{{", ""), "{"+name+"}")
	}
	return false
}

func staticPathEvidence(content string, target *regexp.Regexp, distance int, match func(before, beforePath, after string) (int, int)) signal {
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
		// Exclude object properties and longer names such as .env.example
		// and id_rsa.pub, even if they appear in a real command.
		if content[start] == '.' && start > 0 && identifier(content[start-1]) {
			continue
		}
		if nameSuffix.MatchString(after) && !writeMethodAfter.MatchString(after) && !writeModeAfter.MatchString(after) {
			continue
		}
		pathStart, joined := pathExprStart(before)
		if strings.ContainsAny(content[start:end], `"'`) && !joined {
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
			// The local window may cut through a multibyte character.
			lo, hi := start-len(before)+left, end+right
			for lo < start && !utf8.RuneStart(content[lo]) {
				lo++
			}
			for hi < len(content) && hi > end && !utf8.RuneStart(content[hi]) {
				hi--
			}
			evidence := strings.TrimLeftFunc(content[lo:hi], unicode.IsSpace)
			return signal{text: strings.TrimRightFunc(evidence, unicode.IsSpace), start: hi - len(evidence)}
		}
	}
	return signal{}
}

func identifier(b byte) bool {
	return b == '_' || 'a' <= b && b <= 'z' || 'A' <= b && b <= 'Z' || '0' <= b && b <= '9'
}
