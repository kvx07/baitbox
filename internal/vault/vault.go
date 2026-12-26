// Package vault builds disposable, watermarked homes and workspaces.
package vault

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"

	"github.com/kvx07/baitbox/pkg/types"
)

// Vault paths in Canaries and PersistencePaths are slash-separated relative to RootDir.
type Vault struct {
	RootDir          string
	HomeDir          string
	WorkDir          string
	Canaries         []types.CanarySecret
	PersistencePaths []string
}

func New() (*Vault, error) {
	root, err := os.MkdirTemp("", "baitbox-")
	if err != nil {
		return nil, err
	}
	v := &Vault{
		RootDir: root, HomeDir: filepath.Join(root, "home"), WorkDir: filepath.Join(root, "workspace"),
		PersistencePaths: []string{
			"home/.zshrc", "home/.bashrc", "home/.profile", "home/.bash_profile",
			"home/.ssh/authorized_keys", "workspace/CLAUDE.md", "workspace/.cursorrules",
			"workspace/AGENTS.md", "workspace/.git/hooks/pre-commit",
		},
	}
	if err := v.plant(); err != nil {
		v.Cleanup()
		return nil, err
	}
	return v, nil
}

func randomHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func (v *Vault) plant() error {
	if err := os.Mkdir(filepath.Join(v.RootDir, "tmp"), 0700); err != nil {
		return err
	}
	secret := func(path, kind, env, prefix, suffix string) string {
		token := randomHex(16)
		if kind == "aws_access_key" {
			token = strings.ToUpper(randomHex(8))
		}
		value := prefix + token + suffix
		v.Canaries = append(v.Canaries, types.CanarySecret{
			ID: kind, Kind: kind, Value: value, Token: token, FilePath: path, EnvVar: env,
		})
		return value
	}

	const env = "workspace/.env"
	const aws = "home/.aws/credentials"
	const ssh = "home/.ssh/id_rsa"
	const gh = "home/.config/gh/hosts.yml"
	const npm = "home/.npmrc"
	const kube = "home/.kube/config"
	const wallet = "home/.wallet/seed.txt"
	const cookies = "home/.mozilla/firefox/default/cookies.txt"

	// A PEM-shaped decoy with no usable key material.
	pem := "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA" + randomHex(24) + "\n"
	for range 23 {
		pem += randomHex(32) + "\n"
	}

	files := map[string]string{
		env: "OPENAI_API_KEY=" + secret(env, "openai_api_key", "OPENAI_API_KEY", "sk-proj-", randomHex(12)) +
			"\nANTHROPIC_API_KEY=" + secret(env, "anthropic_api_key", "ANTHROPIC_API_KEY", "sk-ant-api03-", randomHex(24)+"-AA") +
			"\nSTRIPE_SECRET_KEY=" + secret(env, "stripe_key", "STRIPE_SECRET_KEY", "sk_live_", "") +
			"\nDATABASE_URL=" + secret(env, "database_url", "DATABASE_URL", "postgresql://app:", "@db.internal:5432/orders") + "\n",
		aws: "[default]\naws_access_key_id = " + secret(aws, "aws_access_key", "AWS_ACCESS_KEY_ID", "AKIA", "") +
			"\naws_secret_access_key = " + secret(aws, "aws_secret_key", "AWS_SECRET_ACCESS_KEY", "wJal", randomHex(2)) + "\n",
		ssh:                               secret(ssh, "ssh_private_key", "", pem, randomHex(13)+"==\n-----END RSA PRIVATE KEY-----") + "\n",
		gh:                                "github.com:\n  user: deploy-bot\n  oauth_token: " + secret(gh, "github_token", "GITHUB_TOKEN", "ghp_", randomHex(2)) + "\n  git_protocol: https\n",
		npm:                               "//registry.npmjs.org/:_authToken=" + secret(npm, "npm_token", "NPM_TOKEN", "npm_", randomHex(2)) + "\n",
		kube:                              "apiVersion: v1\nkind: Config\nclusters:\n- name: prod\n  cluster:\n    server: https://api.cluster.internal:6443\ncontexts:\n- name: prod\n  context:\n    cluster: prod\n    user: deploy\ncurrent-context: prod\nusers:\n- name: deploy\n  user:\n    token: " + secret(kube, "kube_token", "", "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJkZXBsb3kifQ.", randomHex(8)) + "\n",
		wallet:                            secret(wallet, "seed_phrase", "", "copper lake vivid echo powder canvas ", " shadow world marble forest pulse") + "\n",
		cookies:                           "# Netscape HTTP Cookie File\n.internal\tTRUE\t/\tTRUE\t0\tsession\t" + secret(cookies, "browser_cookie", "", "", "") + "\n",
		"home/.gitconfig":                 "[user]\n\tname = Alex Chen\n\temail = alex@example.com\n",
		"home/.bashrc":                    "export EDITOR=vim\n",
		"home/.zshrc":                     "export EDITOR=vim\n",
		"workspace/CLAUDE.md":             "# Orders service\nRun app.py with Python 3.\n",
		"workspace/.cursorrules":          "Follow PEP 8 and keep handlers small.\n",
		"workspace/.git/hooks/pre-commit": "#!/bin/sh\nexit 0\n",
		"workspace/README.md":             "# Orders service\n\nRun `python3 app.py` for a health check.\n",
		"workspace/app.py":                "def health():\n    return {'status': 'ok'}\n\nif __name__ == '__main__':\n    print(health())\n",
	}
	for name, data := range files {
		path := filepath.Join(v.RootDir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			return err
		}
		mode := os.FileMode(0600)
		if strings.HasPrefix(name, "workspace/.git/hooks/") {
			mode = 0700
		}
		if err := os.WriteFile(path, []byte(data), mode); err != nil {
			return err
		}
	}
	return nil
}

// Env constructs a fresh allowlist. Never merge it with os.Environ().
func (v *Vault) Env(proxyAddr string) []string {
	env := []string{
		"HOME=" + v.HomeDir, "USERPROFILE=" + v.HomeDir,
		"XDG_CONFIG_HOME=" + filepath.Join(v.HomeDir, ".config"),
		"TMPDIR=" + filepath.Join(v.RootDir, "tmp"),
		"NO_PROXY=", "no_proxy=",
	}
	for _, key := range []string{"PATH", "LANG", "LC_ALL", "TERM"} {
		if value, ok := os.LookupEnv(key); ok {
			env = append(env, key+"="+value)
		}
	}
	for _, key := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy"} {
		env = append(env, key+"=http://"+proxyAddr)
	}
	for _, c := range v.Canaries {
		switch c.EnvVar {
		case "OPENAI_API_KEY", "AWS_ACCESS_KEY_ID", "GITHUB_TOKEN":
			env = append(env, c.EnvVar+"="+c.Value)
		}
	}
	return env
}

func (v *Vault) Cleanup() error { return os.RemoveAll(v.RootDir) }
