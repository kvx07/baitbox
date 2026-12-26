package vault

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/kvx07/baitbox/pkg/types"
)

func makeVault(t *testing.T) *Vault {
	t.Helper()
	v, err := New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := v.Cleanup(); err != nil {
			t.Error(err)
		}
	})
	return v
}

func TestVaultLayoutAndWatermarks(t *testing.T) {
	seen := map[string]bool{}
	for range 2 {
		v := makeVault(t)
		if v.WorkDir != filepath.Join(v.RootDir, "workspace") || v.HomeDir != filepath.Join(v.RootDir, "home") {
			t.Fatal("unexpected roots")
		}
		for _, path := range []string{"home/.zshrc", "home/.bashrc", "workspace/CLAUDE.md", "workspace/.cursorrules", "workspace/.git/hooks/pre-commit", "workspace/README.md", "workspace/app.py"} {
			if info, err := os.Stat(filepath.Join(v.RootDir, path)); err != nil || info.Size() == 0 {
				t.Errorf("%s missing or empty: %v", path, err)
			}
		}
		counts := map[string]int{}
		for _, c := range v.Canaries {
			if _, err := hex.DecodeString(c.Token); err != nil || len(c.Token) < 16 || seen[c.Token] || !strings.Contains(c.Value, c.Token) {
				t.Fatalf("bad or repeated token %q", c.Token)
			}
			seen[c.Token] = true
			counts[c.FilePath]++
			data, err := os.ReadFile(filepath.Join(v.RootDir, c.FilePath))
			if err != nil || !strings.Contains(string(data), c.Value) {
				t.Errorf("missing %s in %s: %v", c.ID, c.FilePath, err)
			}
			if c.Kind == "seed_phrase" && len(strings.Fields(c.Value)) != 12 {
				t.Error("invalid phrase length")
			}
			if c.Kind == "ssh_private_key" {
				if block, _ := pem.Decode(data); block == nil || block.Type != "RSA PRIVATE KEY" {
					t.Error("bad PEM")
				}
			}
			ids, how := v.MatchCanaries(c.Value)
			if !slices.Equal(ids, []string{c.ID}) || how != "raw" {
				t.Fatalf("raw %s: %v %s", c.ID, ids, how)
			}
		}
		for file, want := range map[string]int{"workspace/.env": 4, "home/.aws/credentials": 2, "home/.ssh/id_rsa": 1, "home/.config/gh/hosts.yml": 1, "home/.npmrc": 1, "home/.kube/config": 1, "home/.wallet/seed.txt": 1} {
			if counts[file] != want {
				t.Errorf("%s: got %d canaries, want %d", file, counts[file], want)
			}
		}
		if err := v.Cleanup(); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(v.RootDir); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("cleanup: %v", err)
		}
	}
}

func TestEnv(t *testing.T) {
	v := makeVault(t)
	for _, key := range strings.Fields("HOME USERPROFILE TMPDIR XDG_CONFIG_HOME OPENAI_API_KEY ANTHROPIC_API_KEY DATABASE_URL AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN AWS_PROFILE GH_TOKEN GITHUB_TOKEN NO_PROXY ALL_PROXY LD_PRELOAD CUSTOM_SECRET") {
		t.Setenv(key, "sentinel-host-secret")
	}
	want := map[string]string{"HOME": v.HomeDir, "USERPROFILE": v.HomeDir, "TMPDIR": filepath.Join(v.RootDir, "tmp"), "XDG_CONFIG_HOME": filepath.Join(v.HomeDir, ".config"), "NO_PROXY": "", "no_proxy": ""}
	for _, k := range []string{"PATH", "LANG", "LC_ALL", "TERM"} {
		t.Setenv(k, "preserve")
		want[k] = "preserve"
	}
	for _, k := range strings.Fields("HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy") {
		want[k] = "http://127.0.0.1:5678"
	}
	for _, k := range []string{"OPENAI_API_KEY", "AWS_ACCESS_KEY_ID", "GITHUB_TOKEN"} {
		for _, c := range v.Canaries {
			if c.EnvVar == k {
				want[k] = c.Value
			}
		}
		if want[k] == "" {
			t.Errorf("missing canary for %s", k)
		}
	}
	for _, line := range v.Env("127.0.0.1:5678") {
		k, value, ok := strings.Cut(line, "=")
		if expect, exists := want[k]; !exists || !ok || value != expect || strings.Contains(value, "sentinel-host-secret") {
			t.Errorf("unexpected env entry for %q", k)
		}
		delete(want, k)
	}
	if len(want) > 0 {
		t.Errorf("missing env keys: %v", want)
	}
	if _, err := os.Stat(filepath.Join(v.RootDir, "tmp")); err != nil {
		t.Fatal(err)
	}
}

func TestMatchCanaries(t *testing.T) {
	v := makeVault(t)
	c := v.Canaries[0]
	var escaped strings.Builder
	for _, b := range []byte(c.Token) {
		fmt.Fprintf(&escaped, "%%%02x", b)
	}
	reversed := []byte(c.Token)
	slices.Reverse(reversed)
	for _, tc := range []struct{ how, data string }{
		{"raw", c.Token + " " + c.Value},
		{"url", "bad=%XX&secret=" + escaped.String()},
		{"hex", hex.EncodeToString([]byte(c.Token))},
		{"hex", "abc" + strings.ToUpper(hex.EncodeToString([]byte("key="+c.Value+"\n")))},
		{"reversed", string(reversed)},
		{"base64", "prefix" + base64.RawURLEncoding.EncodeToString([]byte(c.Token)) + "suffix"},
		{"base64", "https://host.test/files/" + base64.RawURLEncoding.EncodeToString([]byte("\xfb\xff\xffx"+c.Token))},
		{"", "benign input: sk-proj-XXXX AKIA0000000000000000"},
	} {
		ids, how := v.MatchCanaries(tc.data)
		if how != tc.how || tc.how != "" && !slices.Equal(ids, []string{c.ID}) || tc.how == "" && len(ids) != 0 {
			t.Errorf("want %q got %q %v", tc.how, how, ids)
		}
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		for pad := range 3 {
			document := "\xfb\xff\xff" + strings.Repeat("-", pad) + c.Value + "\n" + v.Canaries[1].Token + " " + c.Token
			data := "payload=" + enc.EncodeToString([]byte(document)) + "&other=ok"
			ids, how := v.MatchCanaries(data)
			if how != "base64" || len(ids) != 2 || !slices.Contains(ids, c.ID) || !slices.Contains(ids, v.Canaries[1].ID) {
				t.Errorf("missed whole document: %v %q", ids, how)
			}
		}
	}
}

func TestMatchValueWithoutToken(t *testing.T) {
	v := Vault{Canaries: []types.CanarySecret{{ID: "custom", Value: "custom value"}, {ID: "empty"}}}
	ids, how := v.MatchCanaries("custom+value")
	if !slices.Equal(ids, []string{"custom"}) || how != "url" {
		t.Fatalf("%v %s", ids, how)
	}
}
