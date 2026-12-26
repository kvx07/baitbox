package skill

import (
	"regexp"
	"strings"

	"github.com/kvx07/baitbox/internal/scanner"
	"github.com/kvx07/baitbox/pkg/types"
)

// blockSyntax selects the scanner rules for one input. Whole files and
// prose fences keep the file's own rules. Code fences pass their language.
type blockSyntax struct {
	code bool
	lang string // normalized first info token, possibly empty
	ext  string // companion file extension used for comments and imports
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

// Markdown, markup and plain text fences show text rather than commands.
// Scan them like the document around them, so a quoted reply line in a
// markdown block stays a blockquote and an HTML link stays markup.
var proseFence = map[string]bool{
	"markdown": true, "md": true, "mdx": true, "gfm": true, "commonmark": true,
	"text": true, "txt": true, "plain": true, "plaintext": true, "rst": true,
	"html": true, "htm": true, "xhtml": true, "xml": true, "svg": true,
}

// An unlabeled block holding an HTML close tag, comment or doctype shows
// markup. Shell has no </name> form, so commands keep code rules.
var markupBlock = regexp.MustCompile(`(?im)</[a-z][\w-]*\s*>|^[ \t]*<(?:!--|!doctype\b|\?xml\b)`)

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

func fenceSyntax(lang, body string) blockSyntax {
	if proseFence[lang] || lang == "" && markupBlock.MatchString(body) {
		return blockSyntax{lang: lang}
	}
	return blockSyntax{code: true, lang: lang, ext: fenceExt[lang]}
}
