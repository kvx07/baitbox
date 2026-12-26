package redact

import (
	"slices"
	"strings"
	"testing"
)

func TestCommand(t *testing.T) {
	args := []string{"tool", "--name", "notes", "--api-key", "sentinel", "--session-token=sentinel", "GITHUB_TOKEN=sentinel", "--endpoint=https://user:sentinel@service.invalid/p?q=sentinel", "https://service.invalid/?key=sentinel", "-H", "sentinel", "--mode", "stdio"}
	before := slices.Clone(args)
	got := Command(args)
	if !slices.Equal(args, before) || strings.Contains(got, "sentinel") || !strings.Contains(got, "--mode stdio") || !strings.Contains(got, "--endpoint=https://service.invalid/p?redacted") {
		t.Fatal(got)
	}
	if s := URL("https://sentinel%zz"); s != "[redacted URL]" {
		t.Fatal(s)
	}
}
