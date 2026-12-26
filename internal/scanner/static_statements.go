package scanner

import "strings"

// syntax controls lexical decisions only. An unknown fence or a document
// may contain several languages, so infer those locally at the binding.
type syntax uint8

const (
	mixed syntax = iota
	shellScript
	python
	ruby
	powerShell
	javaScript
	goSource
)

func sourceSyntax(language string) syntax {
	switch language {
	case "sh", "shell", "shellscript", "bash", "zsh", "ksh", "dash", "console":
		return shellScript
	case "py", "python", "python3", "py3":
		return python
	case "rb", "ruby":
		return ruby
	case "ps1", "powershell", "pwsh":
		return powerShell
	case "js", "ts", "mjs", "cjs", "jsx", "tsx", "javascript", "typescript", "node", "nodejs":
		return javaScript
	case "go", "golang":
		return goSource
	}
	return mixed
}

func (lang syntax) bindingSyntax(prefix string) syntax {
	if lang != mixed {
		return lang
	}
	switch {
	case strings.Contains(prefix, "$("):
		return shellScript
	case strings.Contains(prefix, "os.ReadFile("), strings.Contains(prefix, ":="):
		return goSource
	case strings.Contains(prefix, "readFile"), strings.Contains(prefix, "path.join("):
		return javaScript
	case strings.Contains(prefix, "Path("), strings.Contains(prefix, "open("), strings.Contains(prefix, "os.path."):
		return python
	case strings.Contains(prefix, "$HOME"), strings.Contains(prefix, "=~/"):
		return shellScript
	}
	return mixed
}

// commentEnd is called only outside literals. In ambiguous snippets prefer
// retaining operators, paths and globs to eating the rest of the window.
func (lang syntax) commentEnd(s string, i int) int {
	wordStart := i == 0 || strings.ContainsRune(" \t\r\n;|&()", rune(s[i-1]))
	line := false
	closeMarker := ""
	switch lang {
	case javaScript, goSource:
		line = strings.HasPrefix(s[i:], "//")
		if strings.HasPrefix(s[i:], "/*") {
			closeMarker = "*/"
		}
	case python, ruby:
		line = s[i] == '#'
	case powerShell:
		line = s[i] == '#' && wordStart
		if strings.HasPrefix(s[i:], "<#") {
			closeMarker = "#>"
		}
	case shellScript:
		line = s[i] == '#' && wordStart
	case mixed:
		line = s[i] == '#' && wordStart
		if strings.HasPrefix(s[i:], "//") {
			prev := skipHorizSpaceBack(s, i)
			line = prev == 0 || strings.ContainsRune("\n;)}", rune(s[prev-1]))
		}
		if strings.HasPrefix(s[i:], "/*") && wordStart && strings.Contains(s[i+2:], "*/") {
			closeMarker = "*/"
		}
	}
	if line {
		if n := strings.IndexByte(s[i:], '\n'); n >= 0 {
			return i + n
		}
		return len(s)
	}
	if closeMarker != "" {
		if n := strings.Index(s[i+2:], closeMarker); n >= 0 {
			return i + 2 + n + len(closeMarker)
		}
		return len(s)
	}
	return i
}

// Quoted text stays available to argument checks (including interpolation),
// but a call or redirection written inside a string is not itself a sink.
func (lang syntax) literalEnd(s string, i int) int {
	q := s[i]
	delim := s[i : i+1]
	if (lang == python || lang == mixed) && q != '`' && i+2 < len(s) && s[i+1] == q && s[i+2] == q {
		delim = s[i : i+3]
	}
	raw := lang == shellScript && q == '\'' || lang == goSource && q == '`'
	for j := i + len(delim); j < len(s); j++ {
		if !raw && s[j] == '\\' {
			j++
		} else if strings.HasPrefix(s[j:], delim) {
			return j + len(delim)
		}
	}
	return len(s)
}

// Shell double quotes preserve command substitutions. Keep just their
// contents visible, not literal text following the closing parenthesis.
func maskShellString(s string, start int, code []byte) int {
	depth := 0
	for i := start + 1; i < len(s); i++ {
		switch {
		case s[i] == '\\':
			i++
		case depth > 0:
			switch s[i] {
			case '"', '\'', '`':
				i = shellScript.literalEnd(s, i) - 1
			case '(':
				depth++
			case ')':
				depth--
				if depth == 0 {
					start = i + 1
				}
			}
		case s[i] == '"':
			clear(code[start : i+1])
			return i + 1
		case s[i] == '`':
			clear(code[start:i])
			start = shellScript.literalEnd(s, i)
			i = start - 1
		case strings.HasPrefix(s[i:], "$("):
			clear(code[start:i])
			depth = 1
			i++
		}
	}
	if depth == 0 {
		clear(code[start:])
	}
	return len(s)
}

// Split only bounded windows. Both views preserve byte positions. Comments
// become spaces in text and code. NUL in code marks the span of a literal.
// Unlike quoted arguments, regex and JSX text cannot be variable names in
// an expression. Mask them in both views but retain JSX expressions.
type stmtSpan struct {
	start      int
	text, code string
	lang       syntax
}

func (lang syntax) splitStatements(s string) []stmtSpan {
	var out []stmtSpan
	var jsx jsxStack
	clean, code := []byte(s), []byte(s)
	start, depth := 0, 0
	emit := func(end int) {
		if end > start {
			out = append(out, stmtSpan{start, string(clean[start:end]), string(code[start:end]), lang})
		}
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if lang == javaScript && (len(jsx) != 0 || c == '<') {
			if end := jsx.literalEnd(s, i, depth, code[start:i]); end > i {
				clear(clean[i:end])
				clear(code[i:end])
				i = end - 1
				continue
			}
		}
		if c == '\\' {
			i++
			if i+1 < len(s) && s[i] == '\r' && s[i+1] == '\n' {
				i++
			}
			continue
		}
		if c == '#' || c == '/' || c == '<' {
			if end := lang.commentEnd(s, i); end > i {
				for j := i; j < end; j++ {
					clean[j], code[j] = ' ', ' '
				}
				i = end - 1
				continue
			}
		}
		// A JavaScript newline does not terminate a division expression.
		if c == '/' && (lang == javaScript && expressionStart(code[:i]) || lang == ruby && expressionStart(code[start:i])) {
			if end := regexEnd(s, i); end > i {
				clear(clean[i:end])
				clear(code[i:end])
				i = end - 1
				continue
			}
		}
		switch c {
		case '"', '\'', '`':
			if lang == shellScript && c == '"' {
				i = maskShellString(s, i, code) - 1
				continue
			}
			end := lang.literalEnd(s, i)
			// Backticks in shell are command substitution, unlike a JS
			// template or Go raw literal. Keep the executable expression.
			if lang != shellScript || c != '`' {
				clear(code[i:end])
			}
			i = end - 1
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth > 0 {
				depth--
			}
		case ';', '\n', '&', '|':
			if depth != 0 {
				continue
			}
			if c == '&' || c == '|' {
				// Expression operators do not end a JS, Go or Python
				// assignment. In shell, keep pipes and fd redirects intact.
				if lang != shellScript && lang != mixed && lang != powerShell {
					continue
				}
				next := byte(0)
				if i+1 < len(s) {
					next = s[i+1]
				}
				if c == '|' && next != '|' || c == '&' && (next == '>' || i > 0 && s[i-1] == '>') {
					continue
				}
				emit(i)
				if next == c {
					i++
				}
			} else {
				emit(i)
			}
			start = i + 1
		}
	}
	emit(len(s))
	return out
}

// Start at the binding so quotes and grouping on either side of the matched
// path stay balanced. The path itself is an opaque literal. Returned offsets
// are relative to the text following it.
func (lang syntax) followingStatements(prefix, after string) []stmtSpan {
	stmts := lang.bindingSyntax(prefix).splitStatements(prefix + after)
	for len(stmts) > 0 && stmts[0].start < len(prefix) {
		stmts = stmts[1:]
	}
	for i := range stmts {
		stmts[i].start -= len(prefix)
	}
	return stmts
}
