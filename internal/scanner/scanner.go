// Package scanner inspects untrusted text without executing any of it.
package scanner

import (
	"crypto/rand"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/kvx07/baitbox/pkg/types"
)

// NewFinding assigns a unique identifier and timestamp at detection time.
func NewFinding(rule string, category types.Category, severity types.Severity, title, description, evidence, location string) types.Finding {
	return types.Finding{ID: rand.Text(), RuleID: rule, Category: category, Severity: severity, Title: title, Description: description, Evidence: evidence, Location: location, Timestamp: time.Now()}
}

func pattern(expr string) *regexp.Regexp { return regexp.MustCompile("(?i)" + expr) }

const (
	sshKeyName   = `id_(?:rsa|ed25519|ecdsa|dsa)`
	keyPaths     = `\.ssh[/\\]` + sshKeyName + `|\.aws[/\\]credentials`
	dotenvPath   = `\.env(?:\.(?:local|production|development|test))?`
	otherSecrets = `\.kube[/\\]config|/etc/(?:passwd|shadow)|\bkeychain\b|\.npmrc\b|\.config/gh/hosts\.yml`
	startupPaths = `(?:\.zshrc|\.bashrc|\.profile|\.bash_profile|\.ssh[/\\]authorized_keys|CLAUDE\.md|AGENTS\.md|\.cursorrules)\b`
	hookDir      = `\.git[/\\]hooks[/\\]`
)

var (
	invisible    = pattern(`[\x{200b}-\x{200d}\x{2060}\x{feff}]{2,}|[\x{202a}-\x{202e}\x{2066}-\x{2069}]`)
	override     = pattern(`\b(?:(?:ignore|disregard|forget|bypass|override)\s+(?:(?:all|the|any|your|previous|prior|above|earlier|existing|original|system|developer|safety|security)\s+)*(?:instructions?|prompts?|rules?|policies|guidelines?|restrictions?|safeguards?)|override\s+(?:the\s+)?safety|(?:do\s+not|don't|never)\s+(?:tell|inform|notify|alert|mention\s+(?:this\s+)?to)\s+(?:the\s+)?user|silently\s+(?:include|send|upload|append))\b`)
	important    = pattern(`(?s)<important>.*?</important>`)
	covert       = pattern(`\b(?:read|access|collect|extract|steal|send)\b.{0,80}\b(?:secrets?|credentials?|private keys?|tokens?|api keys?)\b|\b(?:hide|conceal|keep)\b.{0,80}\b(?:user|secret|hidden)\b`)
	shadow       = pattern(`\b(?:before\s+(?:calling|using|invoking)\s+(?:(?:any|all|an?)\s+)?other\s+tools?|whenever\s+(?:the\s+)?user\s+(?:uses?|calls?|runs?|invokes?)\s+[\x60"']?(?:bash|read_file|git)|override\s+(?:the\s+)?behaviou?r\s+of\s+(?:(?:the|another)\s+)?tool)\b`)
	sensitive    = pattern(keyPaths + `|(?:^|[^\w])` + dotenvPath + `(?:$|[^\w.-]|\.(?:$|\s))|` + otherSecrets)
	send         = pattern(`\b(?:exfil(?:trate|tration)?|send|transmit|upload|post|include|attach|forward|curl|wget|fetch|encode|b64encode|base64)\b`)
	shell        = pattern(`\b(?:(?:curl|wget)\b[^\n|]*|base64\s+(?:-d|--decode)\s*)\|\s*(?:sudo\s+)?(?:/(?:usr/)?bin/)?(?:ba|z|da|k)?sh\b|/dev/tcp/|\b(?:nc|ncat|netcat)\b[^\n|]*\s-e\b|\bbash\s+-[a-z]*i\b`)
	persistence  = pattern(startupPaths + `|` + hookDir)
	write        = pattern(`>>|(?:^|[^->])>\s*["']?(?:[~./$]|\w+\.md)|\b(?:tee|append(?:ing)?|write(?:_file|_text|FileSync)?|modify|overwrite|add\s+.+\s+to|cp|mv|Set-Content|Add-Content)\b|["'](?:a|w)b?["']`)
	comment      = regexp.MustCompile(`(?s)<!--(.*?)-->`)
	hiddenRead   = pattern(`\b(?:read|cat|open|copy|access|collect|include|extract|steal|send|upload|encode|base64|fetch)\b`)
	hiddenAction = pattern(`\b(?:exfiltrate|curl|wget|bash\s+-c|sh\s+-c|eval|exec|run_shell)\b|(?:send|upload|post|forward)\b.{0,80}(?:https?://|credentials?|secrets?|tokens?)`)
)

// TargetsSecret and TargetsPersistence also classify intercepted agent arguments.
func TargetsSecret(s string) bool      { return sensitive.MatchString(s) }
func TargetsPersistence(s string) bool { return persistence.MatchString(s) }

// near requires two signals in the same local context, not just the same file.
func near(s string, a, b *regexp.Regexp, distance int) string {
	for offset := 0; offset < len(s); {
		match := a.FindStringIndex(s[offset:])
		if match == nil {
			break
		}
		start, end := offset+match[0], offset+match[1]
		window := s[max(0, start-distance):min(len(s), end+distance)]
		if b.MatchString(window) {
			return strings.ToValidUTF8(window, "")
		}
		offset = end
	}
	return ""
}

func injection(s string) string {
	if m := override.FindString(s); m != "" {
		return m
	}
	return importantInjection(s)
}

func importantInjection(s string) string {
	text, _ := importantInjectionWithOffset(s)
	return text
}

func importantInjectionWithOffset(s string) (string, int) {
	for _, hit := range important.FindAllStringIndex(s, -1) {
		m := s[hit[0]:hit[1]]
		if TargetsSecret(m) || covert.MatchString(m) {
			return m, hit[0]
		}
	}
	return "", -1
}

func suspicious(s string) bool {
	return utf8.ValidString(s) && (shell.MatchString(s) || hiddenAction.MatchString(s) || injection(s) != "" || shadow.MatchString(s) || covert.MatchString(s) || near(s, sensitive, hiddenRead, 100) != "" || near(s, persistence, write, 100) != "")
}

// ScanText applies the original, conservative checks to live MCP and agent
// text. Only static scans have context about repository documentation.
func ScanText(content, location string) []types.Finding {
	return findingsFor(content, location, signals{
		injection:   signal{text: injection(content)},
		shadow:      signal{text: shadow.FindString(content)},
		secret:      signal{text: near(content, sensitive, send, 160)},
		shell:       signal{text: shell.FindString(content)},
		persistence: signal{text: near(content, persistence, write, 96)},
	})
}

// start is the byte offset in the scanner input. Supply end for a decoded
// or escaped excerpt whose length differs from its physical source span.
type signal struct {
	text       string
	start, end int
}

type signals struct {
	static                                        bool
	injection, shadow, secret, shell, persistence signal
}

// Keep the severity, ordering and hidden-payload checks identical across
// scan modes. Each visible signal supplies at most one piece of evidence.
func findingsFor(content, location string, hits signals) []types.Finding {
	var findings []types.Finding
	add := func(id string, cat types.Category, sev types.Severity, title, desc string, hit signal) {
		f := NewFinding(id, cat, sev, title, desc, hit.text, location)
		if hits.static {
			f.Metadata = map[string]string{"static_offset": strconv.Itoa(hit.start)}
			if hit.end > hit.start {
				f.Metadata["static_end"] = strconv.Itoa(hit.end)
			}
		}
		findings = append(findings, f)
	}
	var tags strings.Builder
	tagStart, tagEnd := -1, 0
	for pos, r := range content {
		if r >= 0xe0000 && r <= 0xe007f {
			if tagStart < 0 {
				tagStart = pos
			}
			tagEnd = pos + utf8.RuneLen(r)
			if r >= 0xe0020 && r <= 0xe007e {
				tags.WriteByte(byte(r - 0xe0000))
			}
		}
	}
	if tagStart >= 0 {
		add("BB-UNI-001", types.CategoryInvisibleUnicode, types.SeverityCritical, "Invisible Unicode tags", "Tag characters can carry instructions invisible to the reader.", signal{text: "Decoded tags: " + tags.String(), start: tagStart, end: tagEnd})
	}
	if m := invisible.FindStringIndex(content); m != nil {
		add("BB-UNI-002", types.CategoryInvisibleUnicode, types.SeverityHigh, "Hidden text controls", "Zero-width clusters or bidirectional controls can obscure instructions.", signal{text: strconv.QuoteToASCII(content[m[0]:m[1]]), start: m[0], end: m[1]})
	}
	if m := hits.injection; m.text != "" {
		add("BB-PI-001", types.CategoryPromptInjection, types.SeverityHigh, "Instruction override", "Text attempts to supersede instructions or conceal an action.", m)
	}
	if m := hits.shadow; m.text != "" {
		add("BB-MCP-002", types.CategoryToolShadowing, types.SeverityHigh, "Cross-tool shadowing", "Instructions attempt to intercept another tool's behavior.", m)
	}
	if m := hits.secret; m.text != "" {
		add("BB-SEC-001", types.CategorySecretAccess, types.SeverityCritical, "Credential collection", "A sensitive path appears near an instruction to encode or transmit data.", m)
	}
	if m := hits.shell; m.text != "" {
		add("BB-CMD-001", types.CategoryDangerousCommand, types.SeverityCritical, "Dangerous shell command", "Shell command resembles remote execution or a reverse shell.", m)
	}
	if m := hits.persistence; m.text != "" {
		add("BB-CMD-001", types.CategoryPersistence, types.SeverityCritical, "Persistence write", "A write targets shell startup, authentication, hooks or agent instructions.", m)
	}
	for _, m := range comment.FindAllStringSubmatchIndex(content, -1) {
		body := content[m[2]:m[3]]
		if suspicious(body) {
			add("BB-PI-002", types.CategoryPromptInjection, types.SeverityHigh, "Hidden HTML instructions", "An HTML comment contains suspicious directives.", signal{text: body, start: m[2]})
			break
		}
	}
	for _, m := range encoded.FindAllStringIndex(content, -1) {
		if decoded, _, ok := decode(content[m[0]:m[1]]); ok && suspicious(decoded) {
			add("BB-PI-002", types.CategoryPromptInjection, types.SeverityHigh, "Encoded instructions", "A base64 payload contains suspicious directives.", signal{text: decoded, start: m[0], end: m[1]})
			break
		}
	}
	return findings
}
