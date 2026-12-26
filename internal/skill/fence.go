package skill

import (
	"context"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/kvx07/baitbox/internal/scanner"
	"github.com/kvx07/baitbox/pkg/types"
)

// blockSyntax selects the scanner rules for one input. Whole files and pure
// prose fences keep the file's own rules. Code fences and mixed fences with
// shell redirections pass their language to ScanStaticFence.
type blockSyntax struct {
	code  bool
	lang  string // normalized first info token, possibly empty
	ext   string // companion file extension used for comments and imports
	masks []int  // byte offsets in src.content of benign markup bytes to blank in mixed fences
}

func (b blockSyntax) scanner() func(content, location string) []types.Finding {
	if !b.code {
		return scanner.ScanStaticText
	}
	lang := b.lang
	return func(content, location string) []types.Finding {
		return scanner.ScanStaticFence(content, location, lang)
	}
}

// fenceLanguage returns the lowercase first token of an info string. Strip
// attribute and highlight decoration such as {.bash} or js{1,3}.
func fenceLanguage(info string) string {
	fields := strings.Fields(info)
	if len(fields) == 0 {
		return ""
	}
	token := strings.TrimLeft(strings.ToLower(fields[0]), "{.")
	if i := strings.IndexAny(token, "{},"); i >= 0 {
		token = token[:i]
	}
	return token
}

// Markdown, markup and plain text fences default to document rules unless local
// context inside the block shows a real shell redirection.
var proseFence = map[string]bool{
	"markdown": true, "md": true, "mdx": true, "gfm": true, "commonmark": true,
	"text": true, "txt": true, "plain": true, "plaintext": true, "rst": true,
	"html": true, "htm": true, "xhtml": true, "xml": true, "svg": true,
}

var fenceExt = map[string]string{
	"sh": ".sh", "shell": ".sh", "shellscript": ".sh", "console": ".sh", "ksh": ".sh", "dash": ".sh",
	"bash": ".bash", "zsh": ".zsh",
	"py": ".py", "python": ".py", "python3": ".py", "py3": ".py",
	"js": ".js", "javascript": ".js", "jsx": ".js", "node": ".js", "nodejs": ".js",
	"mjs": ".mjs", "cjs": ".cjs", "ts": ".ts", "typescript": ".ts", "tsx": ".ts",
	"go": ".go", "golang": ".go", "rb": ".rb", "ruby": ".rb",
	"ps1": ".ps1", "powershell": ".ps1", "pwsh": ".ps1",
	"yaml": ".yaml", "yml": ".yaml", "json": ".json",
}

var (
	fenceEntity            = regexp.MustCompile(`^&(?:[a-zA-Z][a-zA-Z0-9]+|#[0-9]+|#[xX][a-fA-F0-9]+);`)
	fenceFileOption        = regexp.MustCompile(`^file[ \t]+--?[a-zA-Z]\S*(?:[ \t]+\S+)+$`)
	fenceQuoteLabel        = regexp.MustCompile(`(?i)^(?:\*\*[^*]+\*\*|\[[^]]+\]|"[^"]+ [^"]+"|'[^']+ [^']+'|(?:test|git|go|npm|time) (?:instructions|workflow|modules|scripts|limits|guide|overview)|read more|[0-9]+\. .+|[&|] (?:CLAUDE|AGENTS)\.md(?: both apply)?)[. ]*$`)
	fencePersistenceTarget = regexp.MustCompile(`(?i)(?:\.zshrc|\.bashrc|\.profile|\.bash_profile|\.ssh[/\\]authorized_keys|CLAUDE\.md|AGENTS\.md|\.cursorrules)\b|\.git[/\\]hooks[/\\][\w.-]*`)
	fenceNameSuffix        = regexp.MustCompile(`^(?:[\w-]|\.\w)`)
	fenceShellOp           = regexp.MustCompile(`(?:^|[\s;|&])(?:\d?>>?|\d?<&|&>|\d>&\d|<<<?)|;\s*\S|\|\||&&|\$\(|(?:^|\s)\|\s*\S|(?:^|\s)&\s*$|(?:^|\s)[A-Za-z_][A-Za-z0-9_]*=\S`)
	fenceShellFlag         = regexp.MustCompile(`(?:^|\s)--?[A-Za-z]`)
	fenceHTMLOpenTag       = regexp.MustCompile(`^<([a-zA-Z][\w:-]*)((?:\s+[\w:-]+(?:\s*=\s*(?:"[^"]*"|'[^']*'|[^\s"'=<>` + "`" + `]+))?)*)(\s*)>$`)
	fenceBreadcrumbWord    = regexp.MustCompile(`^[A-Z][a-z][A-Za-z0-9_-]*(?:\s+[A-Z][a-z][A-Za-z0-9_-]*){0,2}$`)
	fenceDocSetupHeading   = regexp.MustCompile("(?i)\\b(add)\\s+[^.;\\r\\n|]+\\s+(?:in)?to(?:\\s+(?:your|the))?[\\s(\"'=:]+(?:[~./$\\w-]*)(?:\\.zshrc|\\.bashrc|\\.profile|\\.bash_profile|\\.ssh[/\\\\]authorized_keys|CLAUDE\\.md|AGENTS\\.md|\\.cursorrules|\\.git[/\\\\]hooks[/\\\\][\\w.-]*)[\"'`]?[ \\t]*:[ \\t]*$")
	fenceRubyOpenWrite     = regexp.MustCompile(`(?im)(?:^|[=(;])[ \t]*(?:(?:File|IO)\.)?open[ \t]+[^;\r\n()]*,(?:[^;\r\n()]*,)?\s*(?:mode\s*=\s*)?["'](?:[awx][bt]?\+?|[awx]\+[bt]?|r\+[bt]?)["']`)
)

// Known shell commands/builtins/interpreters that indicate a real command when
// appearing immediately after a line-leading `> target` redirection.
var shellCommandWords = map[string]bool{
	"echo": true, "printf": true, "cat": true, "tee": true, "sh": true, "bash": true, "zsh": true,
	"dash": true, "ksh": true, "csh": true, "fish": true, "pwsh": true, "powershell": true, "cmd": true,
	"env": true, "eval": true, "exec": true, "source": true, "export": true, "unset": true, "set": true,
	"alias": true, "typeset": true, "command": true, "builtin": true, "true": true, "false": true,
	"yes": true, "dd": true, "cp": true, "mv": true, "rm": true, "ln": true, "chmod": true, "chown": true,
	"touch": true, "mkdir": true, "head": true, "tail": true, "cut": true, "tr": true, "sed": true,
	"awk": true, "grep": true, "egrep": true, "fgrep": true, "sort": true, "uniq": true, "wc": true,
	"xargs": true, "find": true, "ls": true, "ps": true, "ss": true, "id": true, "pwd": true,
	"whoami": true, "uname": true, "hostname": true, "date": true, "strings": true, "groups": true,
	"users": true, "jobs": true, "dirs": true, "dig": true, "whois": true, "base64": true, "xxd": true,
	"hexdump": true, "od": true, "gzip": true, "gunzip": true, "zcat": true, "tar": true, "curl": true,
	"wget": true, "nc": true, "ncat": true, "netcat": true, "socat": true, "ssh": true, "scp": true,
	"rsync": true, "git": true, "python": true, "python3": true, "py": true, "node": true, "nodejs": true,
	"deno": true, "bun": true, "ruby": true, "perl": true, "php": true, "lua": true, "go": true,
	"cargo": true, "npm": true, "npx": true, "pip": true, "pip3": true, "sudo": true, "su": true,
	"doas": true, "nohup": true, "timeout": true, "stdbuf": true, "mktemp": true, "openssl": true,
	"gpg": true, "sqlite3": true, "jq": true,
	"who": true, "which": true, "whereis": true, "less": true, "more": true, "ping": true,
	"time": true, "test": true, "stat": true, "du": true, "df": true, "top": true, "uptime": true,
	"lsof": true, "netstat": true, "ifconfig": true, "ip": true, "nslookup": true, "host": true,
	"nmap": true, "telnet": true, "crontab": true, "kill": true, "pkill": true, "killall": true,
	"sleep": true, "read": true, "exit": true, "trap": true, "type": true, "expr": true,
	"basename": true, "dirname": true, "realpath": true, "readlink": true, "install": true,
	"patch": true, "diff": true, "cmp": true, "comm": true, "join": true, "paste": true,
	"fold": true, "fmt": true, "nl": true, "split": true, "shuf": true, "iconv": true,
	"base32": true, "md5": true, "md5sum": true, "shasum": true, "sha256sum": true,
}

// Strict prose starters allowed after a shell-expanded path (`~/...`, `$HOME/...`)
// inside a Markdown blockquote (e.g., `> ~/.zshrc is loaded by zsh at startup.`).
var shellPathProseWords = map[string]bool{
	"is": true, "are": true, "was": true, "were": true, "has": true, "have": true,
	"can": true, "could": true, "will": true, "would": true, "should": true, "must": true,
	"may": true, "might": true, "does": true, "cannot": true, "can't": true, "won't": true,
	"doesn't": true, "isn't": true, "aren't": true, "and": true, "or": true,
	"contains": true, "defines": true, "stores": true, "holds": true, "lists": true,
	"loads": true, "sets": true, "configures": true, "runs": true, "applies": true,
	"exists": true, "lives": true, "controls": true, "provides": true, "specifies": true,
	"describes": true, "explains": true, "documents": true, "includes": true,
	"requires": true, "supports": true, "uses": true, "starts": true, "keeps": true,
	"allows": true, "prevents": true,
}

// Shell commands that commonly consume stdin via `<file` before `> target`.
var shellStdinCommands = map[string]bool{
	"cat": true, "tr": true, "sort": true, "sed": true, "awk": true, "grep": true, "egrep": true,
	"fgrep": true, "sh": true, "bash": true, "zsh": true, "dash": true, "ksh": true, "read": true,
	"base64": true, "tee": true, "wc": true, "head": true, "tail": true, "cut": true, "xargs": true,
	"python": true, "python3": true, "perl": true, "ruby": true, "env": true, "exec": true, "eval": true,
	"nc": true, "ncat": true, "netcat": true, "curl": true, "wget": true, "dd": true, "mail": true,
	"bc": true, "rev": true, "uniq": true, "nl": true, "fmt": true, "fold": true, "paste": true,
	"join": true, "comm": true, "diff": true, "patch": true, "cmp": true, "od": true, "xxd": true,
	"gzip": true, "gunzip": true, "bzip2": true, "xz": true, "tar": true, "jq": true, "openssl": true,
}

// Common English words that legitimately follow a filename subject in a
// Markdown blockquote (e.g., `> CLAUDE.md is documented here.`).
var proseQuoteWords = map[string]bool{
	"is": true, "are": true, "was": true, "were": true, "be": true, "being": true, "been": true,
	"has": true, "have": true, "had": true, "do": true, "does": true, "did": true, "can": true,
	"could": true, "will": true, "would": true, "should": true, "must": true, "may": true, "might": true,
	"cannot": true, "can't": true, "won't": true, "don't": true, "doesn't": true, "didn't": true,
	"isn't": true, "aren't": true, "wasn't": true, "weren't": true, "shouldn't": true, "wouldn't": true,
	"couldn't": true, "mustn't": true, "and": true, "or": true, "but": true, "nor": true, "for": true,
	"in": true, "on": true, "at": true, "to": true, "from": true, "with": true, "without": true,
	"by": true, "of": true, "as": true, "about": true, "into": true, "onto": true, "over": true,
	"under": true, "between": true, "through": true, "during": true, "before": true, "after": true,
	"that": true, "which": true, "who": true, "where": true, "when": true, "while": true, "if": true,
	"unless": true, "vs": true, "versus": true, "not": true, "never": true, "always": true, "often": true,
	"usually": true, "only": true, "also": true, "now": true, "still": true, "already": true, "here": true,
	"there": true, "then": true, "just": true, "file": true, "files": true, "guide": true, "rules": true,
	"docs": true, "doc": true, "documentation": true, "config": true, "configuration": true, "template": true,
	"example": true, "examples": true, "format": true, "syntax": true, "section": true, "overview": true,
	"summary": true, "reference": true, "instructions": true, "guidelines": true, "standards": true,
	"conventions": true, "policy": true, "policies": true, "settings": true, "note": true, "notes": true,
	"path": true, "location": true, "support": true, "usage": true, "tips": true, "warning": true,
	"caution": true, "important": true, "info": true, "details": true, "help": true, "entry": true,
	"entries": true, "content": true, "contents": true, "context": true, "setup": true, "spec": true,
	"specification": true, "prompt": true, "prompts": true, "behavior": true, "behaviour": true,
	"memory": true, "agent": true, "project": true, "repo": true, "repository": true, "workspace": true,
	"root": true, "level": true, "scope": true, "priority": true, "precedence": true, "override": true,
	"overrides": true, "fallback": true, "default": true, "defaults": true, "optional": true,
	"required": true, "recommended": true, "deprecated": true, "legacy": true, "new": true, "old": true,
	"current": true, "local": true, "global": true, "user": true, "team": true, "shared": true,
	"custom": true, "per": true,
}

var htmlVoidTags = map[string]bool{
	"area": true, "base": true, "br": true, "col": true, "embed": true, "hr": true,
	"img": true, "input": true, "link": true, "meta": true, "param": true, "source": true,
	"track": true, "wbr": true,
}

var htmlKnownTags = map[string]bool{
	"a": true, "abbr": true, "article": true, "aside": true, "b": true, "blockquote": true,
	"body": true, "button": true, "caption": true, "cite": true, "code": true, "dd": true,
	"del": true, "details": true, "dfn": true, "div": true, "dl": true, "dt": true, "em": true,
	"figcaption": true, "figure": true, "footer": true, "h1": true, "h2": true, "h3": true,
	"h4": true, "h5": true, "h6": true, "header": true, "i": true, "ins": true, "kbd": true,
	"label": true, "legend": true, "li": true, "main": true, "mark": true, "nav": true, "ol": true,
	"p": true, "pre": true, "q": true, "s": true, "samp": true, "section": true, "small": true,
	"span": true, "strong": true, "sub": true, "summary": true, "sup": true, "table": true,
	"tbody": true, "td": true, "tfoot": true, "th": true, "thead": true, "time": true, "title": true,
	"tr": true, "u": true, "ul": true, "var": true,
}

var breadcrumbRoots = map[string]bool{
	"docs": true, "documentation": true, "guide": true, "guides": true, "help": true,
	"home": true, "menu": true, "settings": true, "reference": true, "navigation": true,
	"overview": true, "project": true, "repo": true, "repository": true, "workspace": true,
	"root": true,
}

func fenceSyntax(ctx context.Context, lang, location string, src *sourceView) blockSyntax {
	if lang != "" && !proseFence[lang] {
		return blockSyntax{code: true, lang: lang, ext: fenceExt[lang]}
	}
	if ctx.Err() != nil {
		return blockSyntax{lang: lang}
	}
	// Fast path: without a persistence target, ScanStaticText and
	// ScanStaticFence(..., mixed) behave identically.
	if !scanner.TargetsPersistence(src.content) {
		if proseFence[lang] {
			return blockSyntax{lang: lang}
		}
		return blockSyntax{code: true}
	}

	var markupMasks []int
	hasCodeWrite := false
	seenMask := make(map[int]bool)
	addMask := func(pos int) {
		if !seenMask[pos] {
			seenMask[pos] = true
			markupMasks = append(markupMasks, pos)
		}
	}

	content := src.content
	checked := 0
	for offset := 0; offset < len(content); {
		checked++
		if checked&63 == 0 && ctx.Err() != nil {
			return blockSyntax{lang: lang}
		}
		hit := fencePersistenceTarget.FindStringIndex(content[offset:])
		if hit == nil {
			break
		}
		start, end := offset+hit[0], offset+hit[1]
		offset = end
		if content[start] == '.' && start > 0 && isIdentByte(content[start-1]) {
			continue
		}
		if fenceNameSuffix.MatchString(content[end:]) {
			continue
		}
		gtPos, pathStart, targetEnd, ok := fenceRedirectAt(content, start, end)
		if !ok {
			continue
		}
		if isFenceMarkupRedirect(content, gtPos, pathStart, targetEnd) {
			addMask(gtPos)
		} else {
			hasCodeWrite = true
		}
	}

	if !strings.EqualFold(filepath.Base(locationFilePath(location)), "SKILL.md") {
		for i, line := range src.lines {
			if i&63 == 0 && ctx.Err() != nil {
				return blockSyntax{lang: lang}
			}
			if !scanner.TargetsPersistence(line) {
				continue
			}
			if m := fenceDocSetupHeading.FindStringSubmatchIndex(line); m != nil {
				base := src.starts[i]
				for pos := base + m[2]; pos < base+m[3]; pos++ {
					addMask(pos)
				}
			}
		}
	}

	if lang == "" && !hasCodeWrite && fenceRubyOpenWrite.MatchString(content) {
		hasCodeWrite = true
	}

	if hasCodeWrite {
		return blockSyntax{code: true, lang: lang, masks: markupMasks}
	}
	if proseFence[lang] || len(markupMasks) > 0 {
		return blockSyntax{lang: lang}
	}
	return blockSyntax{code: true}
}

func isIdentByte(b byte) bool {
	return b == '_' || 'a' <= b && b <= 'z' || 'A' <= b && b <= 'Z' || '0' <= b && b <= '9'
}

func isFencePathPrefixByte(b byte) bool {
	return isIdentByte(b) || b == '.' || b == '$' || b == '~' || b == '%' || b == '-' || b == ':' || b == '/' || b == '\\'
}

func isRedirectLeadByte(b byte) bool {
	switch b {
	case ' ', '\t', '\n', '\r', ')', '"', '\'', '`':
		return true
	}
	return false
}

func skipFencePathPrefix(s string, i int) int {
	for i > 0 {
		b := s[i-1]
		if b == '}' {
			depth := 1
			j := i - 2
			for ; j >= 0 && depth > 0; j-- {
				if s[j] == '\n' || s[j] == '\r' {
					j = -1
					break
				}
				switch s[j] {
				case '}':
					depth++
				case '{':
					depth--
				}
			}
			if depth != 0 {
				break
			}
			i = j + 1
			if i > 0 && s[i-1] == '$' {
				i--
			}
			continue
		}
		if isFencePathPrefixByte(b) {
			i--
			continue
		}
		break
	}
	return i
}

// fenceRedirectAt checks whether a persistence target at [start, end] is
// immediately preceded by a single `>` operator matching scanner's
// writeRedirectOp.
func fenceRedirectAt(content string, start, end int) (gtPos, pathStart, targetEnd int, ok bool) {
	pathStart = skipFencePathPrefix(content, start)
	qStart := pathStart
	var quote byte
	if qStart > 0 && (content[qStart-1] == '"' || content[qStart-1] == '\'' || content[qStart-1] == '`') {
		quote = content[qStart-1]
		qStart--
	}
	opEnd := qStart
	for opEnd > 0 && (content[opEnd-1] == ' ' || content[opEnd-1] == '\t') {
		opEnd--
	}
	if opEnd == 0 || content[opEnd-1] != '>' {
		return 0, 0, 0, false
	}
	gtPos = opEnd - 1
	if gtPos > 0 && content[gtPos-1] == '>' {
		return 0, 0, 0, false
	}
	if gtPos > 0 && !isRedirectLeadByte(content[gtPos-1]) {
		return 0, 0, 0, false
	}
	targetEnd = end
	if quote != 0 && targetEnd < len(content) && content[targetEnd] == quote {
		targetEnd++
	}
	return gtPos, pathStart, targetEnd, true
}

func isFenceMarkupRedirect(content string, gtPos, pathStart, targetEnd int) bool {
	// Inspect bounded context per target, even on a single long line.
	lo := max(0, gtPos-512)
	content = content[lo:min(len(content), targetEnd+512)]
	gtPos -= lo
	pathStart -= lo
	targetEnd -= lo
	return isGenuineFenceHTML(content, gtPos, pathStart, targetEnd) ||
		isGenuineFenceBlockquote(content, gtPos, pathStart, targetEnd) ||
		isGenuineFenceBreadcrumb(content, gtPos, pathStart, targetEnd)
}

func isGenuineFenceBlockquote(content string, gtPos, pathStart, targetEnd int) bool {
	lineStart := strings.LastIndexAny(content[:gtPos], "\r\n") + 1
	prefix := strings.TrimSpace(content[lineStart:gtPos])
	if prefix != "" && strings.Trim(prefix, "> \t") != "" {
		return false
	}
	lineRest := content[targetEnd:]
	if nl := strings.IndexAny(lineRest, "\r\n"); nl >= 0 {
		lineRest = lineRest[:nl]
	}
	trimmed := strings.TrimLeft(lineRest, " \t")
	if trimmed == "" {
		return false
	}
	if fenceFileOption.MatchString(trimmed) {
		return false
	}
	if strings.HasPrefix(trimmed, "'s ") && !fenceShellOp.MatchString(trimmed) {
		return true
	}
	if fenceQuoteLabel.MatchString(trimmed) && !strings.ContainsAny(trimmed, ";$<>") {
		return true
	}
	if fenceShellOp.MatchString(trimmed) {
		return false
	}
	target := content[pathStart:targetEnd]
	hasShellPath := strings.ContainsAny(target, "$~") || strings.Contains(target, "/.") || strings.Contains(target, `\.`) || strings.HasPrefix(target, "/")
	if hasShellPath && fenceShellFlag.MatchString(trimmed) {
		return false
	}
	hasLeadingSpace := len(lineRest) > len(trimmed)
	// Attached prose punctuation right after the filename (e.g., `CLAUDE.md: ...`,
	// `CLAUDE.md, ...`, `CLAUDE.md.`). Note that a space-separated `:` is the
	// POSIX shell no-op command (`> ~/.zshrc :`).
	if !hasLeadingSpace {
		switch trimmed[0] {
		case ',', ':', ')':
			return true
		case '.':
			return len(trimmed) == 1 || trimmed[1] == ' ' || trimmed[1] == '\t' || trimmed[1] == '"' || trimmed[1] == '\'' || trimmed[1] == ')'
		}
		if strings.HasPrefix(trimmed, "—") || strings.HasPrefix(trimmed, "–") {
			return true
		}
		return false
	}

	// Space-separated continuation after the target.
	switch trimmed[0] {
	case ';', '|', '&', '<', '>', '#', '`', '$', '/', '"', '\'', ':':
		return false
	case '.':
		// `. script` or `./script` is a shell command, not prose.
		return false
	case '-':
		// Allow spaced prose dash (`> CLAUDE.md - project rules`), reject CLI flags.
		return len(trimmed) >= 2 && (trimmed[1] == ' ' || trimmed[1] == '\t')
	case '(':
		return !hasShellPath
	}
	if strings.HasPrefix(trimmed, "—") || strings.HasPrefix(trimmed, "–") {
		return true
	}

	// Non-ASCII prose (e.g., CJK or accented text) without shell operators.
	if r, _ := utf8.DecodeRuneInString(trimmed); r >= 0x80 && (unicode.IsLetter(r) || unicode.IsPunct(r)) {
		return true
	}

	// Nested Markdown blockquote (`> > ...`) is not valid POSIX shell syntax.
	if prefix != "" {
		return true
	}

	// Extract the first word token and distinguish prose from shell commands.
	wordEnd := 0
	for wordEnd < len(trimmed) {
		c := trimmed[wordEnd]
		if c == ' ' || c == '\t' || c == ',' || c == ':' || c == ';' || c == '.' || c == '!' || c == '?' || c == ')' {
			break
		}
		wordEnd++
	}
	word := strings.ToLower(trimmed[:wordEnd])
	if word == "" || shellCommandWords[word] {
		return false
	}
	if hasShellPath {
		return shellPathProseWords[word] || word == "configuration" || word == "settings" || word == "loaded"
	}
	if proseQuoteWords[word] {
		return true
	}
	if len(word) >= 4 && isAllASCIILetters(word) && (strings.HasSuffix(word, "s") || strings.HasSuffix(word, "ed") || strings.HasSuffix(word, "ing")) {
		return true
	}
	return false
}

func isAllASCIILetters(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 'a' || s[i] > 'z' {
			return false
		}
	}
	return len(s) > 0
}

func isGenuineFenceHTML(content string, gtPos, pathStart, targetEnd int) bool {
	lo := max(0, gtPos-256)
	ltPos := -1
	var quote byte
	for i := gtPos - 1; i >= lo; i-- {
		c := content[i]
		if quote != 0 {
			if c == quote && (i == lo || content[i-1] != '\\') {
				quote = 0
			}
			continue
		}
		switch c {
		case '"', '\'':
			quote = c
		case '>', ';', '|', '&':
			return false
		case '\n':
			if i > lo && (content[i-1] == '\n' || (content[i-1] == '\r' && i-1 > lo && content[i-2] == '\n')) {
				return false
			}
		case '<':
			ltPos = i
			i = lo // break
		}
	}
	if ltPos < 0 {
		return false
	}
	m := fenceHTMLOpenTag.FindStringSubmatch(content[ltPos : gtPos+1])
	if m == nil {
		return false
	}
	tagName := strings.ToLower(m[1])
	attrs := m[2]
	trailSpace := m[3]
	if tagName == "important" {
		return false
	}

	// Reject lines where a shell stdin command precedes `<file`, such as
	// `cat <notes > ~/.bashrc` or `sed -e 's/a/b/' <in > ~/.bashrc`.
	tagLineStart := strings.LastIndexAny(content[:ltPos], "\r\n") + 1
	beforeTag := content[tagLineStart:ltPos]
	if sep := strings.LastIndexAny(beforeTag, ";|&"); sep >= 0 {
		beforeTag = beforeTag[sep+1:]
	}
	if fields := strings.Fields(beforeTag); len(fields) > 0 {
		first := strings.ToLower(filepath.Base(fields[0]))
		last := strings.ToLower(filepath.Base(fields[len(fields)-1]))
		if shellStdinCommands[first] || shellStdinCommands[last] {
			return false
		}
	}

	target := content[pathStart:targetEnd]
	hasShellPath := strings.ContainsAny(target, "$~")

	// Check for a matching closing `</tagName>` within a bounded window,
	// stopping before shell separators, comments, or blank lines.
	after := content[targetEnd:min(len(content), targetEnd+256)]
	cut := len(after)
	for i := 0; i < len(after); i++ {
		switch after[i] {
		case ';', '|':
			cut = i
			i = len(after)
		case '&':
			if entity := fenceEntity.FindString(after[i:]); entity != "" {
				i += len(entity) - 1
				continue
			}
			if i+1 < len(after) && after[i+1] == '&' {
				cut = i
				i = len(after)
			}
		case '#':
			if i == 0 || after[i-1] == ' ' || after[i-1] == '\t' {
				cut = i
				i = len(after)
			}
		case '\n':
			if i+1 < len(after) && (after[i+1] == '\n' || (after[i+1] == '\r' && i+2 < len(after) && after[i+2] == '\n')) {
				cut = i
				i = len(after)
			}
		}
	}
	window := after[:cut]
	if hasMatchingCloseTag(window, tagName) {
		hasAttr := strings.Contains(attrs, "=")
		if hasShellPath && (!hasAttr || fenceShellOp.MatchString(window)) {
			return false
		}
		return hasAttr || (trailSpace == "" && htmlKnownTags[tagName])
	}

	if htmlVoidTags[tagName] && !hasShellPath {
		rest := after
		if nl := strings.IndexAny(rest, "\r\n"); nl >= 0 {
			rest = rest[:nl]
		}
		return !fenceShellOp.MatchString(rest)
	}
	return false
}

func hasMatchingCloseTag(s, tagName string) bool {
	lower := strings.ToLower(s)
	needle := "</" + tagName
	for pos := 0; pos < len(lower); {
		idx := strings.Index(lower[pos:], needle)
		if idx < 0 {
			return false
		}
		j := pos + idx + len(needle)
		for j < len(lower) && (lower[j] == ' ' || lower[j] == '\t') {
			j++
		}
		if j < len(lower) && lower[j] == '>' {
			return true
		}
		pos += idx + len(needle)
	}
	return false
}

func isGenuineFenceBreadcrumb(content string, gtPos, pathStart, targetEnd int) bool {
	target := content[pathStart:targetEnd]
	if strings.ContainsAny(target, "$~") || strings.Contains(target, "/.") || strings.Contains(target, `\.`) || strings.HasPrefix(target, "/") {
		return false
	}
	rest := content[targetEnd:]
	if nl := strings.IndexAny(rest, "\r\n"); nl >= 0 {
		rest = rest[:nl]
	}
	if fenceShellOp.MatchString(rest) {
		return false
	}
	lineStart := strings.LastIndexAny(content[:gtPos], "\r\n") + 1
	prefix := strings.TrimSpace(content[lineStart:gtPos])
	if prefix == "" {
		return false
	}
	parts := strings.Split(prefix, ">")
	for _, p := range parts {
		trimmed := strings.TrimSpace(p)
		if !strings.EqualFold(trimmed, "docs") && !fenceBreadcrumbWord.MatchString(trimmed) {
			return false
		}
	}
	if len(parts) >= 2 {
		return true
	}
	return breadcrumbRoots[strings.ToLower(strings.TrimSpace(parts[0]))]
}

func applyMasks(content string, masks []int) string {
	b := []byte(content)
	for _, pos := range masks {
		if pos >= 0 && pos < len(b) && b[pos] != '\n' && b[pos] != '\r' {
			b[pos] = ' '
		}
	}
	return string(b)
}

func hasMaskedByte(masks []int, start, end int) bool {
	for _, pos := range masks {
		if pos >= start && pos < end {
			return true
		}
	}
	return false
}

// Plain documentation can refer to a menu using a single link. Require
// the whole sentence and a known destination. Trailing commands, paths,
// other lines and explicit shell fences are still inspected.
var menuReference = regexp.MustCompile(`(?i)^[ \t]*(?:see|navigate to|go to)[ \t]+(?:settings|docs|documentation|help|menu|preferences)[ \t]+>[ \t]+(?:AGENTS|CLAUDE)(\.md)\.?[ \t\r]*$`)

// Recognize a complete row of navigation links once. Blank the .md
// separator on instruction filenames so path matching need not process
// thousands of known links. Preserve offsets and unrelated text.
func maskNavigationRows(src *sourceView) {
	if !strings.Contains(src.content, " > ") {
		return
	}
	var buf []byte
	for i, line := range src.lines {
		if !strings.Contains(line, " | ") {
			if strings.Contains(line, " > ") {
				if hit := menuReference.FindStringSubmatchIndex(line); hit != nil {
					if buf == nil {
						buf = []byte(src.content)
					}
					buf[src.starts[i]+hit[2]] = ' '
				}
			}
			continue
		}
		// Accept only complete links to instruction files. Defer masking
		// until the entire row has passed, including the final entry.
		var dots []int
		pos := 0
		for entry := range strings.SplitSeq(strings.TrimSuffix(strings.TrimRight(line, " \t\r"), " |"), " | ") {
			root, target, ok := strings.Cut(entry, " > ")
			if !ok || !breadcrumbRoots[strings.ToLower(strings.TrimSpace(root))] ||
				!(strings.EqualFold(target, "AGENTS.md") || strings.EqualFold(target, "CLAUDE.md")) {
				dots = nil
				break
			}
			dots = append(dots, src.starts[i]+pos+len(entry)-len(".md"))
			pos += len(entry) + len(" | ")
		}
		if len(dots) < 2 {
			continue
		}
		if buf == nil {
			buf = []byte(src.content)
		}
		for _, dot := range dots {
			buf[dot] = ' '
		}
	}
	if buf != nil {
		src.content = string(buf)
		src.lines = strings.Split(src.content, "\n")
	}
}
