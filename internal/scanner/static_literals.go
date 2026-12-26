package scanner

import (
	"bytes"
	"strings"
)

// A slash or '<' after a value is usually division or comparison. Only
// open a literal where an expression can begin. Comments in code have
// already become spaces, and a preceding quoted value ends in NUL.
func expressionStart(code []byte) bool {
	code = bytes.TrimRight(code, " \r\n\t")
	n := len(code)
	if n == 0 {
		return true
	}
	switch code[n-1] {
	case '=', '(', '[', '{', ',', ':', ';', '!', '?', '~', '&', '|', '^', '*', '/', '%', '<', '>':
		return true
	case '+', '-':
		return n == 1 || code[n-2] != code[n-1]
	}
	i := n
	for i > 0 && identifier(code[i-1]) {
		i--
	}
	switch string(code[i:]) {
	case "return", "throw", "case", "yield", "await", "typeof", "when", "if", "unless":
		return i == 0 || code[i-1] != '.'
	}
	return false
}

// The caller has already ruled out an actual JS comment at the opening
// slash. Escaped slashes and slashes inside a character class are data.
// Never consume the rest of the window on an incomplete pattern.
func regexEnd(s string, start int) int {
	inClass := false
	for i := start + 1; i < len(s); i++ {
		switch s[i] {
		case '\r', '\n':
			return start
		case '\\':
			i++
		case '[':
			inClass = true
		case ']':
			inClass = false
		case '/':
			if !inClass {
				i++
				for i < len(s) && 'a' <= s[i] && s[i] <= 'z' {
					i++
				}
				return i
			}
		}
	}
	return start
}

// JSX tags and child text are literals. Braces re-enter normal expression
// scanning, including comments, calls and nested JSX. Each paired element
// records the delimiter depth at which scanning its text should resume.
type jsxElement struct {
	close string
	depth int
	inTag bool
}

type jsxStack []jsxElement

func (stack *jsxStack) literalEnd(s string, i, depth int, prefix []byte) int {
	n := len(*stack)
	if n > 0 && (*stack)[n-1].depth == depth {
		top := &(*stack)[n-1]
		if s[i] == '{' {
			return i
		}
		if top.inTag {
			switch s[i] {
			case '"', '\'':
				return javaScript.literalEnd(s, i)
			case '/':
				if strings.HasPrefix(s[i:], "/>") {
					*stack = (*stack)[:n-1]
					return i + 2
				}
			case '>':
				top.inTag = false
			}
			return i + 1
		}
		if strings.HasPrefix(s[i:], top.close) {
			*stack = (*stack)[:n-1]
			return i + len(top.close)
		}
		if s[i] != '<' {
			return i + 1
		}
	} else if s[i] != '<' || !expressionStart(prefix) {
		return i
	}

	// Require a corresponding close in this bounded statement window. A
	// TypeScript type assertion or generic parameter has no JSX body.
	j := i + 1
	for j < len(s) && (identifier(s[j]) || strings.ContainsRune(".:$-", rune(s[j]))) {
		j++
	}
	if j == len(s) || s[j] != '>' && (j == i+1 || !strings.ContainsRune(" \t\r\n", rune(s[j]))) {
		return i
	}
	close := "</" + s[i+1:j] + ">"
	if !hasJSXClose(s[j:], close) {
		return i
	}
	*stack = append(*stack, jsxElement{close: close, depth: depth, inTag: true})
	return j
}

// A TypeScript assertion or arrow type can precede a closing tag inside
// code. Check potential closers in the JS lexical view, while allowing
// ordinary JSX child text (URLs, apostrophes, and double slashes).
func hasJSXClose(s, close string) bool {
	if !strings.Contains(s, close) {
		return false
	}
	for i := 0; i < len(s); {
		if strings.HasPrefix(s[i:], close) {
			return true
		}
		switch s[i] {
		case '"', '\'', '`':
			if i > 0 && s[i] == '\'' && identifier(s[i-1]) {
				break
			}
			end := javaScript.literalEnd(s, i)
			if end < len(s) || s[end-1] == s[i] {
				i = end
				continue
			}
		case '/':
			// Outside a JS statement a slash pair is valid JSX text.
			if (strings.Contains(s[:i], ";") || strings.Contains(s[:i], "=>")) && (i == 0 || s[i-1] != ':') {
				if end := javaScript.commentEnd(s, i); end > i {
					i = end
					continue
				}
			}
		}
		i++
	}
	return false
}
