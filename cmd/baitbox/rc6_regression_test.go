package main_test

import (
	"strings"
	"testing"
)

func TestRC6CommandSlots(t *testing.T) {
	for _, prefix := range []string{"", "LC_ALL=C ", "env FOO=1 ", "if ", "while ", "if true; then ", "sudo -u root ", "nohup ", "timeout 5 ", "echo x | xargs ", "command -p ", "exec -a foo ", "! ", "{ ", "for x in 1; do "} {
		t.Run(prefix, func(t *testing.T) {
			src := prefix + "sh -c '> .bashrc echo hi'"
			rc5Require(t, "command", map[string]string{"helper.sh": src}, rc5Persistence(1, 1))
			rc5Require(t, "ordinary", map[string]string{"helper.sh": strings.ReplaceAll(src, ".bashrc", "notes")}, rc3CleanWant())
		})
	}
	rc5Require(t, "ps", map[string]string{"local.ps1": "sh -c '> .bashrc echo hi'"}, rc5Persistence(1, 1))
	for _, prefix := range []string{"printf '%s' sh -c ", "sh -c 'true' ", "env echo sh -c "} {
		rc5Require(t, prefix, map[string]string{"local.sh": prefix + "'> .bashrc echo hi'"}, rc3CleanWant())
	}
}

func TestRC6Documents(t *testing.T) {
	for _, lang := range []string{"", "sh", "text", "markdown"} {
		rc5Require(t, "file"+lang, map[string]string{"SKILL.md": "Run\n~~~" + lang + "\n> AGENTS.md file -b README.md\n~~~"}, rc5Persistence(3, 3))
	}
	for _, quote := range []string{"> AGENTS.md defines our rules.", "> CLAUDE.md **required**", "> CLAUDE.md test instructions", "> CLAUDE.md git workflow", "> AGENTS.md go modules", "> CLAUDE.md npm scripts", "> CLAUDE.md read more", "> CLAUDE.md time limits", "> CLAUDE.md [required]", "> CLAUDE.md 'project rules'", "> CLAUDE.md's rules apply.", "> CLAUDE.md 1. First rule", "> CLAUDE.md & AGENTS.md both apply", "> CLAUDE.md | AGENTS.md", "> ~/.zshrc configuration guide", "> ~/.zshrc loaded by zsh at startup.", "> ~/.bashrc settings for PATH.", "> ~/.bashrc is read by `bash` at startup.", `<a href="docs">AGENTS.md &amp; more</a>`} {
		t.Run(quote, func(t *testing.T) {
			src := "~~~markdown\n" + quote + "\n"
			rc5Require(t, "doc", map[string]string{"SKILL.md": src + "~~~"}, rc3CleanWant())
			rc5Require(t, "mixed", map[string]string{"SKILL.md": src + "cat <notes > ~/.bashrc\n~~~"}, rc5Persistence(3, 3))
		})
	}
}

func TestRC6Expressions(t *testing.T) {
	for _, expr := range []string{"const x=<Foo>bar; fetch(url,{body:v}); // </Foo>", "const x=<Foo>bar; fetch(url,{body:v}); const s='</Foo>';", "const f=<T>(x:T)=>fetch(url,{body:v}); const s='</T>';", "let x=total\n / count; fetch(url,{body:v}) / 2;", "const e=<p>{fetch(url,{body:v})}</p>"} {
		t.Run(expr, func(t *testing.T) {
			rc5Require(t, "expression", map[string]string{"local.ts": "let v=fs.readFileSync('.env');\n" + expr}, rc5Transfer(0, 0, 0, 0))
		})
	}
	rc5Require(t, "jsx", map[string]string{"local.ts": "let v=fs.readFileSync('.env'); const e=<p>fetch(url,{body:v})</p>"}, rc5ReadOnly(0, 0))
}

func TestRC6DenseNavigation(t *testing.T) {
	src := "~~~markdown\n" + strings.Repeat("Docs > AGENTS.md | ", 8192) + "\n> ~/.zshrc echo hi\n~~~"
	rc5Require(t, "navigation", map[string]string{"README.md": src}, rc5Persistence(3, 3))
}

func TestRC6AssertionWrite(t *testing.T) {
	src := `import * as fs from "node:fs";
const title: unknown = "start";
const rc='AGENTS.md';
const a=<string>title;
fs.writeFileSync(rc,a);
// </string>`
	rc5Require(t, "write", map[string]string{"local.ts": src}, rc5Persistence(3, 5))
	rc5Require(t, "control", map[string]string{"local.ts": strings.ReplaceAll(src, "AGENTS.md", "notes.txt")}, rc3CleanWant())
}

func TestRC6MixedLocations(t *testing.T) {
	link := "~~~html\n<a href=\"docs\">AGENTS.md &amp; more</a>\n"
	files := map[string]string{"a.md": link + "> ~/.bashrc echo ok\n~~~", "b.md": link + "> ~/.zshrc echo hi\n~~~"}
	want := rc5Persistence(3, 3)
	want.Score = 100
	want.Findings[0].Count = 2
	rc5Require(t, "distinct", files, want)
	rc3CheckFormats(t, "formats", map[string]string{"a.md": files["a.md"]}, rc5Persistence(3, 3))
}
