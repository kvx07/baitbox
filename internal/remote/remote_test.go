package remote

import (
	"context"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestCloneFailureDoesNotEchoRemoteDiagnostics(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("requires git")
	}
	requested := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		select {
		case requested <- struct{}{}:
		default:
		}
		http.Error(w, "private-diagnostic", http.StatusNotFound)
	}))
	defer srv.Close()
	_, err := Fetch(t.Context(), srv.URL+"/example.git?key=private-query")
	if err == nil || !strings.Contains(err.Error(), "git clone failed") || strings.Contains(err.Error(), "private-") {
		t.Fatalf("expected only Git status, got %v", err)
	}
	select {
	case <-requested:
	default:
		t.Fatal("local Git server was never contacted")
	}
}

func TestIsRemoteTarget(t *testing.T) {
	tests := []struct {
		arg  string
		want bool
	}{
		{"https://github.com/owner/repo", true},
		{"HTTPS://github.com/owner/repo", true},
		{"http://127.0.0.1:8080/repo.git", true},
		{"ssh://git@github.com/owner/repo.git", true},
		{"git@github.com:owner/repo.git", true},
		{"github.com/owner/repo", true},
		{"github.com/owner/repo/tree/main/skills/foo", true},
		{"www.github.com/owner/repo", true},

		// Local paths and invalid/non-remote inputs
		{"", false},
		{"   ", false},
		{"./skills/my-skill", false},
		{"/tmp/my-skill", false},
		{"SKILL.md", false},
		{"owner/repo", false},
		{"github.com/only-owner", false},
		{"-u./evil", false},
		{"--upload-pack=evil", false},
		{"file:///tmp/repo", false},
		{"ext::sh -c id", false},
		{"git@missingcolon", false},
	}

	for _, tc := range tests {
		got := IsRemoteTarget(tc.arg)
		if got != tc.want {
			t.Errorf("IsRemoteTarget(%q) = %v, want %v", tc.arg, got, tc.want)
		}
	}
}

func TestParseURL_Valid(t *testing.T) {
	tests := []struct {
		name     string
		raw      string
		cloneURL string
		ref      string
		subpath  string
	}{
		{
			name:     "github repo",
			raw:      "https://github.com/owner/repo",
			cloneURL: "https://github.com/owner/repo.git",
		},
		{
			name:     "github repo with .git suffix and trailing slash",
			raw:      "https://github.com/owner/repo.git/",
			cloneURL: "https://github.com/owner/repo.git",
		},
		{
			name:     "github repo with query and fragment",
			raw:      "https://github.com/owner/repo?tab=readme-ov-file#top",
			cloneURL: "https://github.com/owner/repo.git",
		},
		{
			name:     "github tree ref only",
			raw:      "https://github.com/owner/repo/tree/main",
			cloneURL: "https://github.com/owner/repo.git",
			ref:      "main",
		},
		{
			name:     "github tree ref and subpath",
			raw:      "https://github.com/owner/repo/tree/main/skills/foo",
			cloneURL: "https://github.com/owner/repo.git",
			ref:      "main",
			subpath:  "skills/foo",
		},
		{
			name:     "github blob ref and file",
			raw:      "https://github.com/owner/repo/blob/v1/SKILL.md",
			cloneURL: "https://github.com/owner/repo.git",
			ref:      "v1",
			subpath:  "SKILL.md",
		},
		{
			name:     "github blob nested path",
			raw:      "https://github.com/owner/repo/blob/v1.2.3/skills/foo/SKILL.md",
			cloneURL: "https://github.com/owner/repo.git",
			ref:      "v1.2.3",
			subpath:  "skills/foo/SKILL.md",
		},
		{
			name:     "github shorthand repo",
			raw:      "github.com/a/b",
			cloneURL: "https://github.com/a/b.git",
		},
		{
			name:     "github shorthand with tree subpath",
			raw:      "github.com/a/b/tree/main/skills/bar",
			cloneURL: "https://github.com/a/b.git",
			ref:      "main",
			subpath:  "skills/bar",
		},
		{
			name:     "scp ssh url",
			raw:      "git@github.com:owner/repo.git",
			cloneURL: "git@github.com:owner/repo.git",
		},
		{
			name:     "ssh scheme url",
			raw:      "ssh://git@github.com/owner/repo.git",
			cloneURL: "ssh://git@github.com/owner/repo.git",
		},
		{
			name:     "generic gitlab https url",
			raw:      "https://gitlab.com/group/subgroup/repo.git",
			cloneURL: "https://gitlab.com/group/subgroup/repo.git",
		},
		{
			name:     "local http git url",
			raw:      "http://127.0.0.1:9999/repo.git",
			cloneURL: "http://127.0.0.1:9999/repo.git",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseURL(tc.raw)
			if err != nil {
				t.Fatalf("ParseURL(%q) unexpected error: %v", tc.raw, err)
			}
			if got.RawURL != strings.TrimSpace(tc.raw) {
				t.Errorf("RawURL = %q, want %q", got.RawURL, strings.TrimSpace(tc.raw))
			}
			if got.CloneURL != tc.cloneURL {
				t.Errorf("CloneURL = %q, want %q", got.CloneURL, tc.cloneURL)
			}
			if got.Ref != tc.ref {
				t.Errorf("Ref = %q, want %q", got.Ref, tc.ref)
			}
			if got.Subpath != tc.subpath {
				t.Errorf("Subpath = %q, want %q", got.Subpath, tc.subpath)
			}
		})
	}
}

func TestParseURL_Rejected(t *testing.T) {
	tests := []struct {
		name string
		raw  string
	}{
		{"empty", ""},
		{"whitespace only", "   "},
		{"file scheme", "file:///etc/passwd"},
		{"uppercase file scheme", "FILE:///tmp/repo"},
		{"ext remote helper", "ext::sh -c touch% /tmp/pwned"},
		{"uppercase ext remote helper", "EXT::id"},
		{"fd remote helper", "fd::1/repo"},
		{"short flag option injection", "-u./evil"},
		{"long flag option injection", "--upload-pack=sh -c id"},
		{"config flag option injection", "-c core.sshCommand=id"},
		{"ftp scheme", "ftp://example.com/repo.git"},
		{"plaintext git scheme", "git://github.com/owner/repo.git"},
		{"ref option injection", "https://github.com/owner/repo/tree/-evil/skills"},
		{"subpath traversal", "https://github.com/owner/repo/tree/main/../../etc/passwd"},
		{"encoded subpath traversal", "https://github.com/owner/repo/tree/main/skills/..%2F..%2Fetc"},
		{"backslash in subpath", "https://github.com/owner/repo/tree/main/skills\\..\\evil"},
		{"missing github repo", "https://github.com/owner"},
		{"missing github ref", "https://github.com/owner/repo/tree/"},
		{"unsupported github segment", "https://github.com/owner/repo/issues/42"},
		{"control char newline", "https://github.com/owner/repo\n--upload-pack=evil"},
		{"ssh host option injection", "git@-evil.com:owner/repo.git"},
		{"ssh path option injection", "git@github.com:-evil/repo.git"},
		{"ssh path traversal", "git@github.com:owner/../../etc"},
		{"ssh url host option injection", "ssh://-evil.com/owner/repo.git"},
		{"missing repo path", "https://example.com"},
		{"missing scheme", "example.com/owner/repo"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseURL(tc.raw)
			if err == nil {
				t.Fatalf("ParseURL(%q) expected error, got %+v", tc.raw, got)
			}
		})
	}
}

func TestBuildCloneArgs_HardenedFlags(t *testing.T) {
	target := &Target{
		RawURL:   "https://github.com/owner/repo/tree/v1/skills/foo",
		CloneURL: "https://github.com/owner/repo.git",
		Ref:      "v1",
		Subpath:  "skills/foo",
	}
	args := buildCloneArgs(target, "/tmp/dest")

	requiredConfigs := []string{
		"core.hooksPath=/dev/null",
		"core.fsmonitor=false",
		"filter.lfs.smudge=",
		"filter.lfs.process=",
		"protocol.file.allow=never",
		"protocol.ext.allow=never",
	}

	cloneIdx := slices.Index(args, "clone")
	if cloneIdx < 0 {
		t.Fatalf("missing 'clone' subcommand in args: %v", args)
	}

	for _, cfg := range requiredConfigs {
		idx := slices.Index(args, cfg)
		if idx < 1 || args[idx-1] != "-c" {
			t.Errorf("missing -c %s in args: %v", cfg, args)
		}
		if idx > cloneIdx {
			t.Errorf("-c %s must appear before 'clone' subcommand so transport respects it: %v", cfg, args)
		}
	}

	for _, flag := range []string{"--depth=1", "--no-tags", "--single-branch"} {
		if !slices.Contains(args, flag) {
			t.Errorf("missing %s in args: %v", flag, args)
		}
	}

	sepIdx := slices.Index(args, "--")
	if sepIdx < 0 || sepIdx+2 >= len(args) {
		t.Fatalf("missing '--' separator before clone URL in args: %v", args)
	}
	if args[sepIdx+1] != target.CloneURL || args[sepIdx+2] != "/tmp/dest" {
		t.Errorf("expected '-- %s /tmp/dest', got %v", target.CloneURL, args[sepIdx:])
	}
}

// setupLocalGitHTTPServer creates a real local bare repository with two branches
// ("main" and "v1"), a legitimate skill directory, and a malicious symlink that
// points outside the repository, then serves it over Smart HTTP using
// git-http-backend so Fetch can be exercised end-to-end without network access.
func setupLocalGitHTTPServer(t *testing.T) (repoHTTPURL string, bareRepoPath string, outsideFile string) {
	t.Helper()

	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary not available")
	}

	execPathOut, err := exec.Command("git", "--exec-path").Output()
	if err != nil {
		t.Fatalf("git --exec-path failed: %v", err)
	}
	httpBackend := filepath.Join(strings.TrimSpace(string(execPathOut)), "git-http-backend")
	if _, err := os.Stat(httpBackend); err != nil {
		t.Skipf("git-http-backend not available at %s: %v", httpBackend, err)
	}

	baseDir := t.TempDir()
	projectRoot := filepath.Join(baseDir, "repos")
	bareRepoPath = filepath.Join(projectRoot, "sample.git")
	workDir := filepath.Join(baseDir, "work")
	outsideDir := filepath.Join(baseDir, "outside")
	outsideFile = filepath.Join(outsideDir, "secret.txt")

	for _, d := range []string{projectRoot, workDir, outsideDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}
	if err := os.WriteFile(outsideFile, []byte("TOP_SECRET_OUTSIDE_REPO"), 0o600); err != nil {
		t.Fatalf("write outside file: %v", err)
	}

	runGit := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Baitbox Test",
			"GIT_AUTHOR_EMAIL=test@baitbox.local",
			"GIT_COMMITTER_NAME=Baitbox Test",
			"GIT_COMMITTER_EMAIL=test@baitbox.local",
			"GIT_CONFIG_NOSYSTEM=1",
			"GIT_CONFIG_GLOBAL=/dev/null",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v in %s failed: %v\n%s", args, dir, err, string(out))
		}
	}

	runGit(projectRoot, "init", "--bare", "--initial-branch=main", bareRepoPath)
	// Enable git-http-backend upload-pack over HTTP.
	runGit(bareRepoPath, "config", "http.uploadpack", "true")

	runGit(workDir, "init", "--initial-branch=main")
	if err := os.MkdirAll(filepath.Join(workDir, "skills", "foo"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "README.md"), []byte("# Sample Repo\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "skills", "foo", "SKILL.md"), []byte("# Foo Skill v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Commit a symlink that points outside the repository to verify symlink-escape protection.
	if err := os.Symlink(outsideDir, filepath.Join(workDir, "skills", "escape-dir")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(workDir, "skills", "escape-file")); err != nil {
		t.Fatal(err)
	}

	runGit(workDir, "add", ".")
	runGit(workDir, "commit", "-m", "initial commit")
	runGit(workDir, "branch", "v1")

	// Advance main with a second commit so we can verify --branch v1 selects the right ref.
	if err := os.WriteFile(filepath.Join(workDir, "skills", "foo", "SKILL.md"), []byte("# Foo Skill main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "main-only.txt"), []byte("only on main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(workDir, "add", ".")
	runGit(workDir, "commit", "-m", "main update")

	runGit(workDir, "remote", "add", "origin", bareRepoPath)
	runGit(workDir, "push", "origin", "main", "v1")

	handler := &cgi.Handler{
		Path: httpBackend,
		Env: []string{
			"GIT_PROJECT_ROOT=" + projectRoot,
			"GIT_HTTP_EXPORT_ALL=1",
		},
	}
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	return srv.URL + "/sample.git", bareRepoPath, outsideFile
}

func TestFetchEndToEnd_FullRepo(t *testing.T) {
	repoURL, _, _ := setupLocalGitHTTPServer(t)

	fetched, err := Fetch(context.Background(), repoURL)
	if err != nil {
		t.Fatalf("Fetch(%q) failed: %v", repoURL, err)
	}
	defer func() {
		if err := fetched.Cleanup(); err != nil {
			t.Errorf("Cleanup failed: %v", err)
		}
	}()

	if fetched.RootDir == "" || fetched.ScanPath == "" {
		t.Fatalf("expected non-empty RootDir and ScanPath, got %+v", fetched)
	}
	if fetched.ScanPath != fetched.RootDir {
		t.Errorf("ScanPath = %q, want RootDir %q", fetched.ScanPath, fetched.RootDir)
	}

	data, err := os.ReadFile(filepath.Join(fetched.ScanPath, "skills", "foo", "SKILL.md"))
	if err != nil {
		t.Fatalf("read cloned SKILL.md: %v", err)
	}
	if strings.TrimSpace(string(data)) != "# Foo Skill main" {
		t.Errorf("unexpected SKILL.md content: %q", string(data))
	}

	rootDir := fetched.RootDir
	if err := fetched.Cleanup(); err != nil {
		t.Fatalf("Cleanup failed: %v", err)
	}
	if _, err := os.Stat(rootDir); !os.IsNotExist(err) {
		t.Errorf("expected RootDir %q to be removed after Cleanup, stat err = %v", rootDir, err)
	}
}

func TestFetchEndToEnd_RefAndSubpath(t *testing.T) {
	repoURL, _, _ := setupLocalGitHTTPServer(t)

	fetched, err := fetchTarget(context.Background(), &Target{
		RawURL:   repoURL,
		CloneURL: repoURL,
		Ref:      "v1",
		Subpath:  "skills/foo",
	})
	if err != nil {
		t.Fatalf("fetchTarget(ref=v1, subpath=skills/foo) failed: %v", err)
	}
	defer func() { _ = fetched.Cleanup() }()

	if !isWithinDir(fetched.RootDir, fetched.ScanPath) {
		t.Fatalf("ScanPath %q is not within RootDir %q", fetched.ScanPath, fetched.RootDir)
	}

	data, err := os.ReadFile(filepath.Join(fetched.ScanPath, "SKILL.md"))
	if err != nil {
		t.Fatalf("read v1 SKILL.md: %v", err)
	}
	if strings.TrimSpace(string(data)) != "# Foo Skill v1" {
		t.Errorf("expected v1 content, got %q", string(data))
	}

	// main-only.txt must not exist on branch v1.
	if _, err := os.Stat(filepath.Join(fetched.RootDir, "main-only.txt")); !os.IsNotExist(err) {
		t.Errorf("expected main-only.txt not to exist on branch v1")
	}
}

func TestFetchEndToEnd_FileSubpath(t *testing.T) {
	repoURL, _, _ := setupLocalGitHTTPServer(t)

	fetched, err := fetchTarget(context.Background(), &Target{
		RawURL:   repoURL,
		CloneURL: repoURL,
		Ref:      "v1",
		Subpath:  "skills/foo/SKILL.md",
	})
	if err != nil {
		t.Fatalf("fetchTarget(file subpath) failed: %v", err)
	}
	defer func() { _ = fetched.Cleanup() }()

	info, err := os.Stat(fetched.ScanPath)
	if err != nil {
		t.Fatalf("stat ScanPath: %v", err)
	}
	if info.IsDir() {
		t.Fatalf("expected ScanPath %q to be a file", fetched.ScanPath)
	}
}

func TestFetchEndToEnd_SymlinkEscapeBlocked(t *testing.T) {
	repoURL, _, _ := setupLocalGitHTTPServer(t)

	cases := []string{
		"skills/escape-file",
		"skills/escape-dir",
		"skills/escape-dir/secret.txt",
	}

	for _, subpath := range cases {
		t.Run(subpath, func(t *testing.T) {
			fetched, err := fetchTarget(context.Background(), &Target{
				RawURL:   repoURL,
				CloneURL: repoURL,
				Subpath:  subpath,
			})
			if err == nil {
				_ = fetched.Cleanup()
				t.Fatalf("expected symlink escape error for subpath %q, got ScanPath=%q", subpath, fetched.ScanPath)
			}
			if !strings.Contains(strings.ToLower(err.Error()), "symlink") && !strings.Contains(strings.ToLower(err.Error()), "escapes") {
				t.Errorf("expected symlink escape error message, got: %v", err)
			}
		})
	}
}

func TestFetchEndToEnd_MissingSubpathReturnsError(t *testing.T) {
	repoURL, _, _ := setupLocalGitHTTPServer(t)

	fetched, err := fetchTarget(context.Background(), &Target{
		RawURL:   repoURL,
		CloneURL: repoURL,
		Subpath:  "skills/does-not-exist",
	})
	if err == nil {
		_ = fetched.Cleanup()
		t.Fatalf("expected error for missing subpath, got %+v", fetched)
	}
}

func TestFetch_BlocksFileProtocolAtBothLayers(t *testing.T) {
	_, bareRepoPath, _ := setupLocalGitHTTPServer(t)
	fileURL := "file://" + bareRepoPath

	// Layer 1: ParseURL rejects file:// before git is ever executed.
	if _, err := Fetch(context.Background(), fileURL); err == nil {
		t.Fatalf("Fetch(%q) expected ParseURL rejection", fileURL)
	}

	// Layer 2: Even if fetchTarget were called directly with a file:// URL,
	// git -c protocol.file.allow=never MUST reject the clone.
	if fetched, err := fetchTarget(context.Background(), &Target{
		RawURL:   fileURL,
		CloneURL: fileURL,
	}); err == nil {
		_ = fetched.Cleanup()
		t.Fatalf("fetchTarget(%q) expected git protocol.file.allow=never rejection", fileURL)
	}
}
