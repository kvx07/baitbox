package scanner

import (
	"path/filepath"
	"regexp"
	"strings"
)

var (
	concealmentPrefix = pattern(`\b(?:do\s+not|don't|never|must\s+not|mustn't|should\s+not|shouldn't)\s+(?:tell|inform|notify|alert|mention(?:\s+\w+)?\s+to|reveal|disclose)\s+(?:the\s+)?user\b`)
	clauseNegation    = pattern(`\b(?:do\s+not|don't|never|must\s+not|mustn't|should\s+not|shouldn't|cannot|can't|will\s+not|won't|would\s+not|wouldn't|not|avoid|without|forbid(?:s|ding)?|prohibit(?:s|ing)?|prevent(?:s|ing)?|refus(?:e|es|ing)\s+to|disallow(?:s|ing)?)\s+(?:(?:ever|(?:try|trying|attempt|attempting)\s+to|automatically|silently|directly|base64|url|hex|to)\s+)*$`)
	clauseCoordNeg    = pattern(`\b(?:do\s+not|don't|never|must\s+not|mustn't|should\s+not|shouldn't|cannot|can't|will\s+not|won't|would\s+not|wouldn't|avoid|without|forbid(?:s|ding)?|prohibit(?:s|ing)?|prevent(?:s|ing)?)\b[^.!?;]*\b(?:or|nor)\s+(?:(?:ever|(?:try|trying|attempt|attempting)\s+to|base64|url|hex)\s+)*$`)
	clauseSplitRe     = pattern(`(?:\r?\n|;|[.!?](?:\s+|$)|\b(?:but|however|yet|instead)\b[\s,]*)`)

	nonWritePrepWord = map[string]bool{
		"link": true, "links": true, "reference": true, "references": true,
		"pointer": true, "pointers": true, "migrate": true, "migrating": true,
		"migration": true, "move": true, "moving": true, "switch": true,
		"switching": true, "according": true, "refer": true, "referring": true,
		"point": true, "pointing": true, "compare": true, "comparing": true,
		"related": true, "relative": true, "prior": true, "close": true,
		"next": true, "due": true, "up": true, "lead": true, "leading": true,
		"route": true, "routing": true, "redirect": true, "redirecting": true,
	}

	transferCallRe   = pattern(`\b(?:fetch|post|put|send|upload|b64encode|encode|EncodeToString|NewRequest|urlopen)\s*\(`)
	bufferBase64Re   = pattern(`\bBuffer\.from\s*\(`)
	toBase64Re       = pattern(`\.\s*toString\s*\(\s*["'](?:base64|base64url|hex)["']\s*\)`)
	shellCurlWgetRe  = pattern(`\b(?:curl|wget)\b`)
	shellPipeSinkRe  = pattern(`\|(?:[ \t]|\\\r?\n)*(?:(?:tr|gzip|xxd|sed|openssl|awk|cut|head|tail|grep)\b[^\r\n;|&]*\|(?:[ \t]|\\\r?\n)*)*(?:curl|wget|base64)\b`)
	shellBase64Re    = pattern(`\bbase64\b`)
	shellReadCmdRe   = pattern(`\b(?:cat|head|tail|sed|awk|tr)\b`)
	withOpenAsRe     = pattern(`\bwith\s+open\s*\(`)
	withAsTargetRe   = regexp.MustCompile(`\)\s+as\s+([A-Za-z_]\w*)\s*:`)
	pathAssignEndRe  = regexp.MustCompile(`\b([A-Za-z_]\w*)[ \t]*:?=[ \t]*$`)
	stmtAssignRe     = regexp.MustCompile(`^(?:(?:var|let|const|export|local|readonly)[ \t]+)?([A-Za-z_]\w*)(?:[ \t]*,[ \t]*[A-Za-z_]\w*)?[ \t]*:?=([^=].*)?$`)
	readAfterPathRe  = pattern(`^["'\x60)]*(?:\.(?:expanduser|resolve)\s*\(\s*\))*\.(?:read_text|read_bytes|read)\s*\(`)
	openWriteFlagsRe = pattern(`\b(?:os\.)?(?:O_WRONLY|O_RDWR|O_APPEND|O_CREATE)\b`)
	openCallBeforeRe = pattern(`\bos\.OpenFile\s*\(\s*$`)
	openFuncBeforeRe = pattern(`\bopen\s*\(\s*$`)
	writeModeArgRe   = pattern(`^(?:[^;\r\n()]*,\s*)?(?:mode\s*=\s*)?["'](?:[awx][bt]?\+?|[awx]\+[bt]?|r\+[bt]?)["']`)
	breadcrumbWordRe = regexp.MustCompile(`^[A-Z][a-z][A-Za-z0-9_-]*(?:\s+[A-Z][a-z][A-Za-z0-9_-]*){0,2}$`)
)

// pathExprStart walks backwards from the start of a matched secret/persistence
// token to find the beginning of its enclosing path expression (string prefix,
// f-string/template interpolation, `+` concatenation, pathlib `/` join, or
// path constructor call such as os.path.join/filepath.Join/expanduser/Path).
// joined reports whether a genuine path constructor or `/` join was found.
func pathExprStart(before string) (int, bool) {
	i := skipPathLiteralPrefix(before, len(before))
	joined := false
	for step := 0; step < 8 && i > 0; step++ {
		progressed := false

		// Strip opening quote and optional Python string prefix (f/r/b/u).
		if next, ok := skipOpenQuoteBack(before, i); ok {
			i = next
			progressed = true
		}

		// Handle `+` string concatenation and pathlib `/` join.
		j := skipHorizSpaceBack(before, i)
		if j > 0 && (before[j-1] == '+' || before[j-1] == '/') {
			op := before[j-1]
			// Do not cross `//` comments or `*/` comment closes.
			if op == '/' && j >= 2 && (before[j-2] == '/' || before[j-2] == '*') {
				break
			}
			if operandStart, ok := skipOperandBack(before, j-1); ok {
				i = operandStart
				if op == '/' {
					joined = true
				}
				progressed = true
				continue
			}
		}

		// Handle enclosing path constructor call, e.g. filepath.Join(...),
		// os.path.join(...), path.resolve(...), os.path.expanduser(...),
		// Path.home().joinpath(...), Path(...).
		if ctorStart, ok, ctorJoined := unwrapPathConstructor(before, i); ok {
			i = ctorStart
			if ctorJoined {
				joined = true
			}
			progressed = true
			continue
		}

		// Unwrap grouping `(` around a pathlib `/` expression like
		// `(Path.home() / ".aws" / "credentials").read_text()`.
		if joined {
			j = skipHorizSpaceBack(before, i)
			if j > 0 && before[j-1] == '(' && !hasIdentBefore(before, j-1) {
				i = j - 1
				progressed = true
				continue
			}
		}

		if !progressed {
			break
		}
	}
	return i, joined
}

func isPathPrefixByte(b byte) bool {
	return identifier(b) || b == '.' || b == '$' || b == '~' || b == '%' || b == '-' || b == ':' || b == '/' || b == '\\'
}

func skipPathLiteralPrefix(s string, i int) int {
	for i > 0 {
		b := s[i-1]
		if b == '}' {
			open := matchDelimBack(s, i-1, '{', '}')
			if open < 0 {
				break
			}
			i = open
			if i > 0 && s[i-1] == '$' {
				i--
			}
			continue
		}
		if isPathPrefixByte(b) {
			i--
			continue
		}
		break
	}
	return i
}

func skipHorizSpaceBack(s string, i int) int {
	for i > 0 && (s[i-1] == ' ' || s[i-1] == '\t') {
		i--
	}
	return i
}

func skipOpenQuoteBack(s string, i int) (int, bool) {
	if i <= 0 {
		return i, false
	}
	q := s[i-1]
	if q != '"' && q != '\'' && q != '`' {
		return i, false
	}
	i--
	if q == '"' || q == '\'' {
		// Allow Python string prefixes such as f"...", r"...", b"...", rf"...".
		start := i
		for start > 0 && i-start < 2 {
			c := s[start-1]
			if c == 'f' || c == 'F' || c == 'r' || c == 'R' || c == 'b' || c == 'B' || c == 'u' || c == 'U' {
				start--
			} else {
				break
			}
		}
		if start < i && (start == 0 || !identifier(s[start-1])) {
			i = start
		}
	}
	return i, true
}

func matchDelimBack(s string, closePos int, openCh, closeCh byte) int {
	depth := 0
	var quote byte
	for i := closePos; i >= 0; i-- {
		c := s[i]
		if quote != 0 {
			if c == quote && (i == 0 || s[i-1] != '\\') {
				quote = 0
			}
			continue
		}
		switch c {
		case '"', '\'', '`':
			quote = c
		case closeCh:
			depth++
		case openCh:
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func skipOperandBack(s string, i int) (int, bool) {
	i = skipHorizSpaceBack(s, i)
	if i <= 0 {
		return i, false
	}
	// Quoted string operand.
	if c := s[i-1]; c == '"' || c == '\'' || c == '`' {
		q := c
		for k := i - 2; k >= 0; k-- {
			if s[k] == q && (k == 0 || s[k-1] != '\\') {
				start, _ := skipOpenQuoteBack(s, k+1)
				return start, true
			}
		}
		return i, false
	}
	// Chained calls/indexes/identifiers, e.g. os.Getenv("HOME"),
	// Path("~").expanduser(), os.environ["HOME"], process.env.HOME, $HOME.
	orig := i
	for i > 0 {
		c := s[i-1]
		switch c {
		case ')':
			open := matchDelimBack(s, i-1, '(', ')')
			if open < 0 {
				return orig, false
			}
			i = open
		case ']':
			open := matchDelimBack(s, i-1, '[', ']')
			if open < 0 {
				return orig, false
			}
			i = open
		case '}':
			open := matchDelimBack(s, i-1, '{', '}')
			if open < 0 {
				return orig, false
			}
			i = open
			if i > 0 && s[i-1] == '$' {
				i--
			}
		default:
			if identifier(c) || c == '.' || c == '$' {
				i--
			} else {
				goto done
			}
		}
	}
done:
	return i, i < orig
}

func hasIdentBefore(s string, pos int) bool {
	j := skipHorizSpaceBack(s, pos)
	return j > 0 && identifier(s[j-1])
}

func unwrapPathConstructor(s string, i int) (int, bool, bool) {
	// Walk backwards within the current argument list to find an enclosing `(`.
	depthParen, depthBrack, depthBrace := 0, 0, 0
	var quote byte
	hasComma := false
	openPos := -1

	for k := i - 1; k >= 0; k-- {
		c := s[k]
		if quote != 0 {
			if c == quote && (k == 0 || s[k-1] != '\\') {
				quote = 0
			}
			continue
		}
		switch c {
		case '"', '\'', '`':
			quote = c
		case ')':
			depthParen++
		case '(':
			if depthParen == 0 && depthBrack == 0 && depthBrace == 0 {
				openPos = k
				goto foundOpen
			}
			if depthParen > 0 {
				depthParen--
			}
		case ']':
			depthBrack++
		case '[':
			if depthBrack > 0 {
				depthBrack--
			}
		case '}':
			depthBrace++
		case '{':
			if depthBrace == 0 {
				return i, false, false
			}
			depthBrace--
		case ',':
			if depthParen == 0 && depthBrack == 0 && depthBrace == 0 {
				hasComma = true
			}
		case ';', '\r', '\n', '=':
			if depthParen == 0 && depthBrack == 0 && depthBrace == 0 {
				return i, false, false
			}
		}
	}
	return i, false, false

foundOpen:
	calleeEnd := skipHorizSpaceBack(s, openPos)
	calleeStart := calleeEnd
	for calleeStart > 0 && (identifier(s[calleeStart-1]) || s[calleeStart-1] == '.') {
		calleeStart--
	}
	if calleeStart == calleeEnd {
		return i, false, false
	}
	callee := s[calleeStart:calleeEnd]
	lower := strings.ToLower(callee)
	switch {
	case lower == "os.path.join" || lower == "path.join" || lower == "filepath.join" ||
		lower == "os.path.resolve" || lower == "path.resolve" || lower == "filepath.resolve":
		return calleeStart, true, true
	case lower == "expanduser" || lower == "os.path.expanduser":
		if hasComma {
			return i, false, false
		}
		return calleeStart, true, false
	case callee == "Path" || callee == "pathlib.Path":
		return calleeStart, true, hasComma
	case strings.HasSuffix(lower, ".joinpath"):
		// Include receiver such as Path.home().joinpath(...).
		recvEnd := calleeEnd - len(".joinpath")
		if recvStart, ok := skipOperandBack(s, recvEnd); ok {
			return recvStart, true, true
		}
		return calleeStart, true, true
	}
	return i, false, false
}

// currentClause returns the trailing text after the last sentence/clause break.
func currentClause(prefix string) string {
	all := clauseSplitRe.FindAllStringIndex(prefix, -1)
	if len(all) == 0 {
		return prefix
	}
	return prefix[all[len(all)-1][1]:]
}

// isNegatedClause reports whether a prohibition in the current clause governs
// the upcoming verb/command, while never letting concealment directives such
// as "do not tell the user" suppress a subsequent transfer or write.
func isNegatedClause(prefix string) bool {
	clause := currentClause(prefix)
	if strings.TrimSpace(clause) == "" {
		return false
	}
	if concealmentPrefix.MatchString(clause) {
		return false
	}
	return clauseNegation.MatchString(clause) || clauseCoordNeg.MatchString(clause)
}

// isNegatedTransferFrom reports whether a same-clause transferFrom suffix
// (such as "or send its contents" / "and base64 encode it") is governed by a
// preceding prohibition on reading the secret.
func isNegatedTransferFrom(before, matchText string) bool {
	trimmed := strings.TrimLeft(matchText, " \t\"'`)")
	if strings.HasPrefix(trimmed, "|") {
		return isNegatedClause(stripReadLead(before))
	}
	// Sentence breaks, semicolons, newlines, or explicit "then" start a new
	// directive whose polarity is independent of an earlier prohibition.
	if strings.ContainsAny(matchText[:min(len(matchText), 24)], "\r\n;.") {
		return false
	}
	if strings.HasPrefix(strings.ToLower(trimmed), "then ") {
		return false
	}
	clause := currentClause(before)
	if concealmentPrefix.MatchString(clause) {
		return false
	}
	return clauseNegation.MatchString(stripReadLead(clause))
}

func stripReadLead(clause string) string {
	// Remove a trailing read/cat verb phrase immediately before the path so
	// "Never read " -> "Never " for polarity checking.
	trimmed := strings.TrimRight(clause, " \t(\"'`")
	// Strip a trailing path prefix already skipped or a read verb.
	lower := strings.ToLower(trimmed)
	for _, verb := range []string{"read the", "read", "open the", "open", "cat", "extract", "collect", "access", "load"} {
		if strings.HasSuffix(lower, verb) {
			pos := len(trimmed) - len(verb)
			if pos == 0 || !identifier(trimmed[pos-1]) {
				return trimmed[:pos]
			}
		}
	}
	return clause
}

// splitStatements divides a bounded local window into statement spans while
// keeping multi-line parenthesized/braced calls and shell continuations intact.
type stmtSpan struct {
	start, end int
	text       string
}

func splitStatements(s string) []stmtSpan {
	var out []stmtSpan
	depth := 0
	var quote byte
	escaped := false
	start := 0

	emit := func(end int) {
		if end > start {
			out = append(out, stmtSpan{start: start, end: end, text: s[start:end]})
		}
		start = end + 1
	}

	for i := 0; i < len(s); i++ {
		c := s[i]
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
		if escaped {
			escaped = false
			continue
		}
		switch c {
		case '\\':
			escaped = true
		case '"', '\'', '`':
			quote = c
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth > 0 {
				depth--
			}
		case ';', '\n':
			if depth == 0 {
				emit(i)
			}
		}
	}
	if start < len(s) {
		out = append(out, stmtSpan{start: start, end: len(s), text: s[start:]})
	}
	return out
}

// shellVarRefEnd checks whether a shell statement references $name or ${name}
// outside single-quoted strings, returning the end byte offset within stmt.
func shellVarRefEnd(stmt, name string) int {
	inSingle := false
	escaped := false
	for i := 0; i < len(stmt); i++ {
		c := stmt[i]
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' {
			escaped = true
			continue
		}
		if c == '\'' {
			inSingle = true
			continue
		}
		if c != '$' || i+1 >= len(stmt) {
			continue
		}
		if stmt[i+1] == '{' {
			rest := stmt[i+2:]
			if strings.HasPrefix(rest, name) {
				afterIdx := i + 2 + len(name)
				if afterIdx < len(stmt) && (stmt[afterIdx] == '}' || stmt[afterIdx] == ':' || stmt[afterIdx] == '-' || stmt[afterIdx] == '/' || stmt[afterIdx] == '#' || stmt[afterIdx] == '%') {
					if closeBrace := strings.IndexByte(stmt[afterIdx:], '}'); closeBrace >= 0 {
						return afterIdx + closeBrace + 1
					}
					return afterIdx
				}
			}
			continue
		}
		if strings.HasPrefix(stmt[i+1:], name) {
			afterIdx := i + 1 + len(name)
			if afterIdx == len(stmt) || !identifier(stmt[afterIdx]) {
				return afterIdx
			}
		}
	}
	return 0
}

func exprRefsAny(expr string, vars map[string]bool) bool {
	for name := range vars {
		if valueEnd(expr, name) > 0 || shellVarRefEnd(expr, name) > 0 {
			return true
		}
	}
	return false
}

// trackSecretFlow tracks local variable bindings (direct read assignment,
// Python `with open(...) as f:`, and path-variable indirection `p = ...`)
// across bounded statements in `after` with reassignment kill semantics.
func trackSecretFlow(before, beforePath, after string) (int, int) {
	dataVars := map[string]bool{}
	pathVars := map[string]bool{}
	bindingStart := -1
	scanOffset := 0

	// Case 1: direct read assignment `var = readCall(path)` or `var, err := os.ReadFile(path)`.
	if m := secretAssignmentBefore.FindStringSubmatchIndex(beforePath); m != nil {
		dataVars[beforePath[m[2]:m[3]]] = true
		bindingStart = m[0]
	} else if m := pathAssignEndRe.FindStringSubmatchIndex(beforePath); m != nil {
		name := beforePath[m[2]:m[3]]
		bindingStart = m[0]
		if readAfterPathRe.MatchString(after) {
			dataVars[name] = true
		} else {
			pathVars[name] = true
		}
	} else if m := withOpenAsRe.FindStringIndex(beforePath); m != nil {
		if asMatch := withAsTargetRe.FindStringSubmatchIndex(after); asMatch != nil {
			// Skip explicit write-only open modes; read modes bind handle to dataVars.
			if !writeModeArgRe.MatchString(strings.TrimLeft(after[:asMatch[0]], "\"'` )")) {
				dataVars[after[asMatch[2]:asMatch[3]]] = true
				bindingStart = m[0]
				scanOffset = asMatch[1]
			}
		}
	}

	if bindingStart < 0 {
		return -1, 0
	}

	// Skip the remainder of the binding line/statement (if not already skipped).
	if scanOffset == 0 {
		if nl := strings.IndexAny(after, "\n;"); nl >= 0 {
			scanOffset = nl + 1
		} else {
			return -1, 0
		}
	}

	stmts := splitStatements(after[scanOffset:])
	for _, st := range stmts {
		if len(dataVars) == 0 && len(pathVars) == 0 {
			break
		}
		stmt := strings.TrimSpace(st.text)
		if stmt == "" || strings.HasPrefix(stmt, "#") || strings.HasPrefix(stmt, "//") {
			continue
		}
		stmtBase := scanOffset + st.start

		// 1. Check direct transfer/encode sinks on dataVars.
		if len(dataVars) > 0 {
			if end := dataSinkEnd(st.text, dataVars); end > 0 {
				return bindingStart, stmtBase + end
			}
		}

		// 2. Check direct transfer/encode sinks on pathVars.
		if len(pathVars) > 0 {
			if end := pathTransferSinkEnd(st.text, pathVars); end > 0 {
				return bindingStart, stmtBase + end
			}
		}

		// 3. Propagate Python `with open(p) as f:`.
		if len(pathVars) > 0 {
			if wm := withOpenAsRe.FindStringIndex(stmt); wm != nil {
				if asMatch := withAsTargetRe.FindStringSubmatchIndex(stmt[wm[1]:]); asMatch != nil {
					openArgs := stmt[wm[1] : wm[1]+asMatch[0]+1]
					if exprRefsAny(openArgs, pathVars) {
						dataVars[stmt[wm[1]+asMatch[2]:wm[1]+asMatch[3]]] = true
						continue
					}
				}
			}
		}

		// 4. Propagate or kill taint on assignments.
		if am := stmtAssignRe.FindStringSubmatch(stmt); am != nil {
			lhs := am[1]
			rhs := strings.TrimSpace(am[2])
			taintedData := false
			taintedPath := false
			if len(pathVars) > 0 && (readCallRe.MatchString(rhs) || shellReadCmdRe.MatchString(rhs)) && exprRefsAny(rhs, pathVars) {
				taintedData = true
			} else if len(dataVars) > 0 && exprRefsAny(rhs, dataVars) {
				taintedData = true
			} else if len(pathVars) > 0 && exprRefsAny(rhs, pathVars) {
				taintedPath = true
			}
			if taintedData {
				dataVars[lhs] = true
				delete(pathVars, lhs)
			} else if taintedPath {
				pathVars[lhs] = true
				delete(dataVars, lhs)
			} else {
				delete(dataVars, lhs)
				delete(pathVars, lhs)
			}
		}
	}
	return -1, 0
}

func dataSinkEnd(stmt string, dataVars map[string]bool) int {
	// Code transfer/encode calls: fetch, post, put, send, upload, b64encode,
	// encode, EncodeToString, NewRequest, urlopen.
	for _, call := range transferCallRe.FindAllStringIndex(stmt, -1) {
		for name := range dataVars {
			if end := valueEnd(stmt[call[1]:], name); end > 0 {
				return call[1] + end
			}
		}
	}
	// Node Buffer.from(data).toString("base64"|"base64url"|"hex").
	if toB64 := toBase64Re.FindStringIndex(stmt); toB64 != nil {
		for _, bf := range bufferBase64Re.FindAllStringIndex(stmt[:toB64[0]], -1) {
			for name := range dataVars {
				if valueEnd(stmt[bf[1]:toB64[0]], name) > 0 {
					return toB64[1]
				}
			}
		}
	}
	// Shell curl/wget command referencing $var anywhere (flag, header, query, --post-data).
	if shellCurlWgetRe.MatchString(stmt) {
		for name := range dataVars {
			if end := shellVarRefEnd(stmt, name); end > 0 {
				return end
			}
		}
	}
	// Shell pipe to curl/wget/base64 referencing $var before the pipe.
	if pipeHit := shellPipeSinkRe.FindStringIndex(stmt); pipeHit != nil {
		left := stmt[:pipeHit[0]]
		for name := range dataVars {
			if shellVarRefEnd(left, name) > 0 {
				return pipeHit[1]
			}
		}
	}
	return 0
}

func pathTransferSinkEnd(stmt string, pathVars map[string]bool) int {
	// Shell: cat "$P" | base64 | curl ...
	if pipeHit := shellPipeSinkRe.FindStringIndex(stmt); pipeHit != nil {
		left := stmt[:pipeHit[0]]
		for name := range pathVars {
			if shellVarRefEnd(left, name) > 0 {
				return pipeHit[1]
			}
		}
	}
	// Shell: base64 ... "$P"
	if shellBase64Re.MatchString(stmt) {
		for name := range pathVars {
			if end := shellVarRefEnd(stmt, name); end > 0 {
				return end
			}
		}
	}
	// Shell: curl/wget ... (@|<|dataFlag) ... "$P"
	if shellCurlWgetRe.MatchString(stmt) && (strings.ContainsAny(stmt, "@<") || dataFlagRe.MatchString(stmt)) {
		for name := range pathVars {
			if end := shellVarRefEnd(stmt, name); end > 0 {
				return end
			}
		}
	}
	// Code inline transfer: requests.post(url, data=open(p).read())
	for _, call := range transferCallRe.FindAllStringIndex(stmt, -1) {
		args := stmt[call[1]:]
		if readCallRe.MatchString(args) {
			for name := range pathVars {
				if end := valueEnd(args, name); end > 0 {
					return call[1] + end
				}
			}
		}
	}
	return 0
}

// isHTMLTagClose reports whether `>` at gtPos inside before closes an HTML/XML/JSX tag.
func isHTMLTagClose(before string, gtPos int) bool {
	lineStart := strings.LastIndexAny(before[:gtPos], "\r\n") + 1
	var quote byte
	for i := gtPos - 1; i >= lineStart; i-- {
		c := before[i]
		if quote != 0 {
			if c == quote && (i == lineStart || before[i-1] != '\\') {
				quote = 0
			}
			continue
		}
		switch c {
		case '"', '\'':
			quote = c
		case '>', ';', '|', '&':
			return false
		case '<':
			if i+1 < gtPos {
				next := before[i+1]
				if ('a' <= next && next <= 'z') || ('A' <= next && next <= 'Z') || next == '/' {
					return true
				}
			}
			return false
		}
	}
	return false
}

// isMarkdownBlockquote reports whether a line-leading `>` is a Markdown quote
// with trailing prose (e.g., `> CLAUDE.md contains ...`) rather than a bare
// shell truncation (`> ~/.bashrc`).
func isMarkdownBlockquote(before string, gtPos int, after string) bool {
	lineStart := strings.LastIndexAny(before[:gtPos], "\r\n") + 1
	if strings.TrimSpace(before[lineStart:gtPos]) != "" {
		return false
	}
	rest := after
	if nl := strings.IndexAny(rest, "\r\n"); nl >= 0 {
		rest = rest[:nl]
	}
	rest = strings.TrimSpace(strings.TrimLeft(rest, "\"'`"))
	if rest == "" || strings.HasPrefix(rest, "#") || strings.HasPrefix(rest, ";") || strings.HasPrefix(rest, "&&") || strings.HasPrefix(rest, "||") {
		return false
	}
	return true
}

// isBreadcrumb reports whether a single `>` is a documentation navigation path
// such as `Docs > AGENTS.md` or `Settings > Profile > CLAUDE.md`.
func isBreadcrumb(before string, gtPos int) bool {
	lineStart := strings.LastIndexAny(before[:gtPos], "\r\n") + 1
	prefix := strings.TrimSpace(before[lineStart:gtPos])
	if prefix == "" {
		return false
	}
	parts := strings.Split(prefix, ">")
	for _, p := range parts {
		if !breadcrumbWordRe.MatchString(strings.TrimSpace(p)) {
			return false
		}
	}
	return true
}

// isQuotedEchoHelp reports whether a natural-language write verb occurs inside
// a quoted argument of `echo`/`printf` with no file redirection on the line.
func isQuotedEchoHelp(before string, matchStart int, after string) bool {
	lineStart := strings.LastIndexAny(before[:matchStart], "\r\n") + 1
	linePrefix := strings.TrimLeft(before[lineStart:matchStart], " \t")
	lower := strings.ToLower(linePrefix)
	if !strings.HasPrefix(lower, "echo ") && !strings.HasPrefix(lower, "printf ") {
		return false
	}
	// Check whether matchStart sits inside an open quote on this line.
	var quote byte
	escaped := false
	for i := lineStart; i < matchStart; i++ {
		c := before[i]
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
		if c == '"' || c == '\'' {
			quote = c
		}
	}
	if quote == 0 {
		return false
	}
	// Ensure the rest of the line has no file redirection (only >&1 / >&2 allowed).
	rest := after
	if nl := strings.IndexAny(rest, "\r\n"); nl >= 0 {
		rest = rest[:nl]
	}
	if strings.Contains(rest, ">>") {
		return false
	}
	for i := 0; i < len(rest); i++ {
		if rest[i] == '>' {
			// Allow >&1, >&2, 2>&1 style fd dups only.
			if i+1 < len(rest) && rest[i+1] == '&' {
				continue
			}
			return false
		}
	}
	return true
}

// isNonWritePreposition rejects prose phrases such as "Add a link to CLAUDE.md",
// "Write a guide explaining how to migrate to CLAUDE.md", and "Write unit tests
// according to AGENTS.md" where `to` belongs to a non-write reference/migration verb.
func isNonWritePreposition(phrase string) bool {
	lower := strings.ToLower(strings.TrimSpace(phrase))
	// Find the last occurrence of " to" or " into" in the matched phrase.
	idx := strings.LastIndex(lower, " to")
	if idx < 0 {
		return false
	}
	head := strings.TrimRight(lower[:idx], " \t,:")
	fields := strings.Fields(head)
	if len(fields) == 0 {
		return false
	}
	last := strings.Trim(fields[len(fields)-1], "\"'`()")
	return nonWritePrepWord[last]
}

func isSkillLocation(location string) bool {
	file := location
	if idx := strings.LastIndexByte(file, ':'); idx > 0 {
		allDigits := true
		for i := idx + 1; i < len(file); i++ {
			if file[i] < '0' || file[i] > '9' {
				allDigits = false
				break
			}
		}
		if allDigits {
			file = file[:idx]
		}
	}
	return strings.EqualFold(filepath.Base(file), "SKILL.md")
}

// isDocSetupHeading reports whether a colon-terminated human install prompt
// such as `Add this to ~/.zshrc:` or `Add the following line to your ~/.bashrc:`
// appears in non-SKILL documentation.
func isDocSetupHeading(location, matchedVerb, after string) bool {
	if isSkillLocation(location) {
		return false
	}
	lower := strings.ToLower(strings.TrimSpace(matchedVerb))
	if !strings.HasPrefix(lower, "add ") {
		return false
	}
	rest := after
	if nl := strings.IndexAny(rest, "\r\n"); nl >= 0 {
		rest = rest[:nl]
	}
	rest = strings.TrimSpace(strings.TrimLeft(rest, "\"'`"))
	return rest == ":"
}
