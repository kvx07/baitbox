package remote

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/kvx07/baitbox/internal/procgroup"
)

// Target represents a parsed and validated remote Git repository target.
type Target struct {
	RawURL   string
	CloneURL string
	Ref      string // branch/tag if parsed from /tree/<ref>/... or /blob/<ref>/...
	Subpath  string // relative subdirectory or file inside repo if parsed from /tree/<ref>/<subpath> or /blob/<ref>/<subpath>
}

// Fetched holds the local filesystem locations of a safely cloned remote repository.
type Fetched struct {
	RootDir  string // temp clone directory to clean up
	ScanPath string // absolute path to scan — either RootDir or filepath.Join(RootDir, Subpath) validated to stay inside RootDir
	Cleanup  func() error
}

// IsRemoteTarget reports whether arg looks like a remote Git/GitHub target
// (https://, http://, git@, ssh://, or shorthand github.com/owner/repo...).
func IsRemoteTarget(arg string) bool {
	s := strings.TrimSpace(arg)
	if s == "" || strings.HasPrefix(s, "-") {
		return false
	}

	lower := strings.ToLower(s)
	switch {
	case strings.HasPrefix(lower, "https://"),
		strings.HasPrefix(lower, "http://"),
		strings.HasPrefix(lower, "ssh://"):
		return true
	case strings.HasPrefix(lower, "git@"):
		return len(s) > len("git@") && strings.Contains(s[len("git@"):], ":")
	case strings.HasPrefix(lower, "github.com/"):
		rest := strings.Trim(s[len("github.com/"):], "/")
		parts := strings.Split(rest, "/")
		return len(parts) >= 2 && parts[0] != "" && parts[1] != ""
	case strings.HasPrefix(lower, "www.github.com/"):
		rest := strings.Trim(s[len("www.github.com/"):], "/")
		parts := strings.Split(rest, "/")
		return len(parts) >= 2 && parts[0] != "" && parts[1] != ""
	default:
		return false
	}
}

// ParseURL validates and parses a remote Git URL, GitHub /tree/<ref>/<subpath>
// or /blob/<ref>/<subpath> URL, or shorthand github.com/owner/repo target.
//
// It rejects dangerous protocols (file://, ext::, remote helper :: syntax),
// control characters, option injection (leading '-'), and path traversal ('..').
func ParseURL(raw string) (*Target, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("remote URL is empty")
	}
	if containsControlChar(trimmed) {
		return nil, errors.New("remote URL contains control characters")
	}
	if strings.HasPrefix(trimmed, "-") {
		return nil, fmt.Errorf("invalid remote URL %q: leading dash is not allowed", trimmed)
	}

	lower := strings.ToLower(trimmed)

	// Explicitly reject dangerous schemes and git remote-helper syntax (<helper>::<addr>).
	if strings.HasPrefix(lower, "file:") {
		return nil, fmt.Errorf("disallowed URL scheme in %q: file:// protocol is forbidden", trimmed)
	}
	if strings.HasPrefix(lower, "ext::") {
		return nil, fmt.Errorf("disallowed URL scheme in %q: ext:: protocol is forbidden", trimmed)
	}
	if hasGitRemoteHelperSyntax(trimmed) {
		return nil, fmt.Errorf("disallowed git remote helper syntax in %q", trimmed)
	}

	// Handle SCP-style SSH URLs: git@host:owner/repo(.git)
	if strings.HasPrefix(lower, "git@") {
		return parseSCPSSH(trimmed)
	}

	// Normalize GitHub shorthand (github.com/owner/repo...) to https://.
	normalized := trimmed
	if strings.HasPrefix(lower, "github.com/") || strings.HasPrefix(lower, "www.github.com/") {
		normalized = "https://" + trimmed
	}

	u, err := url.Parse(normalized)
	if err != nil {
		return nil, fmt.Errorf("invalid remote URL %q: %w", trimmed, err)
	}

	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "https", "http", "ssh":
		// Allowed schemes only.
	case "":
		return nil, fmt.Errorf("invalid remote URL %q: missing URL scheme", trimmed)
	default:
		return nil, fmt.Errorf("disallowed URL scheme %q in %q", scheme, trimmed)
	}

	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("invalid remote URL %q: missing host", trimmed)
	}
	if strings.HasPrefix(host, "-") {
		return nil, fmt.Errorf("invalid remote URL %q: host must not start with '-'", trimmed)
	}

	// Reject raw-path encoded traversal like %2e%2e or %2f.. before normalization.
	if u.RawPath != "" && hasUnsafePathChars(u.RawPath) {
		return nil, fmt.Errorf("invalid remote URL %q: unsafe path encoding", trimmed)
	}

	cleanHost := strings.ToLower(host)
	if (scheme == "https" || scheme == "http") && (cleanHost == "github.com" || cleanHost == "www.github.com") {
		return parseGitHubHTTP(trimmed, u)
	}

	if u.Path == "" || u.Path == "/" {
		return nil, fmt.Errorf("invalid remote URL %q: missing repository path", trimmed)
	}
	if strings.HasPrefix(strings.TrimPrefix(u.Path, "/"), "-") {
		return nil, fmt.Errorf("invalid remote URL %q: repository path must not start with '-'", trimmed)
	}

	// Strip fragment when forming CloneURL.
	cloneU := *u
	cloneU.Fragment = ""
	cloneURL := cloneU.String()
	if strings.HasPrefix(cloneURL, "-") {
		return nil, fmt.Errorf("invalid clone URL %q", cloneURL)
	}

	return &Target{
		RawURL:   trimmed,
		CloneURL: cloneURL,
	}, nil
}

func parseSCPSSH(raw string) (*Target, error) {
	if strings.ContainsAny(raw, " \t\r\n") {
		return nil, fmt.Errorf("invalid SSH remote URL %q: whitespace is not allowed", raw)
	}
	if strings.Contains(raw, "::") {
		return nil, fmt.Errorf("disallowed git remote helper syntax in %q", raw)
	}

	afterUser := raw[len("git@"):]
	colonIdx := strings.IndexByte(afterUser, ':')
	if colonIdx <= 0 || colonIdx == len(afterUser)-1 {
		return nil, fmt.Errorf("invalid SSH remote URL %q: expected git@host:path", raw)
	}

	host := afterUser[:colonIdx]
	repoPath := afterUser[colonIdx+1:]

	if strings.HasPrefix(host, "-") || strings.Contains(host, "/") {
		return nil, fmt.Errorf("invalid SSH host %q in %q", host, raw)
	}
	if strings.HasPrefix(repoPath, "-") || strings.HasPrefix(repoPath, "/") {
		return nil, fmt.Errorf("invalid SSH repository path %q in %q", repoPath, raw)
	}
	for _, seg := range strings.Split(repoPath, "/") {
		if seg == ".." {
			return nil, fmt.Errorf("invalid SSH repository path %q: path traversal is forbidden", repoPath)
		}
	}

	return &Target{
		RawURL:   raw,
		CloneURL: raw,
	}, nil
}

func parseGitHubHTTP(raw string, u *url.URL) (*Target, error) {
	rawPath := strings.Trim(u.Path, "/")
	if rawPath == "" {
		return nil, fmt.Errorf("invalid GitHub URL %q: missing owner and repository", raw)
	}

	rawSegments := strings.Split(rawPath, "/")
	if len(rawSegments) < 2 || rawSegments[0] == "" || rawSegments[1] == "" {
		return nil, fmt.Errorf("invalid GitHub URL %q: expected github.com/<owner>/<repo>", raw)
	}

	owner := rawSegments[0]
	repo := strings.TrimSuffix(rawSegments[1], ".git")
	if owner == "." || owner == ".." || strings.HasPrefix(owner, "-") {
		return nil, fmt.Errorf("invalid GitHub owner %q in %q", owner, raw)
	}
	if repo == "" || repo == "." || repo == ".." || strings.HasPrefix(repo, "-") {
		return nil, fmt.Errorf("invalid GitHub repository %q in %q", rawSegments[1], raw)
	}

	scheme := strings.ToLower(u.Scheme)
	hostPort := "github.com"
	if p := u.Port(); p != "" {
		hostPort = "github.com:" + p
	}

	target := &Target{
		RawURL:   raw,
		CloneURL: fmt.Sprintf("%s://%s/%s/%s.git", scheme, hostPort, owner, repo),
	}

	if len(rawSegments) == 2 {
		return target, nil
	}

	mode := rawSegments[2]
	if mode != "tree" && mode != "blob" {
		return nil, fmt.Errorf("unsupported GitHub URL path segment %q in %q (expected /tree/<ref> or /blob/<ref>)", mode, raw)
	}
	if len(rawSegments) < 4 || rawSegments[3] == "" {
		return nil, fmt.Errorf("invalid GitHub URL %q: missing ref after /%s/", raw, mode)
	}

	ref := rawSegments[3]
	if err := validateRef(ref); err != nil {
		return nil, fmt.Errorf("invalid ref %q in %q: %w", ref, raw, err)
	}
	target.Ref = ref

	if len(rawSegments) > 4 {
		subpath, err := validateSubpath(strings.Join(rawSegments[4:], "/"))
		if err != nil {
			return nil, fmt.Errorf("invalid subpath in %q: %w", raw, err)
		}
		target.Subpath = subpath
	}

	return target, nil
}

func validateRef(ref string) error {
	if ref == "" {
		return errors.New("ref is empty")
	}
	if strings.HasPrefix(ref, "-") {
		return errors.New("ref must not start with '-'")
	}
	if ref == "." || ref == ".." || strings.Contains(ref, "..") {
		return errors.New("ref must not contain '..'")
	}
	if strings.ContainsAny(ref, " \t\r\n~^:?*[\\") || containsControlChar(ref) {
		return errors.New("ref contains disallowed characters")
	}
	return nil
}

func validateSubpath(sub string) (string, error) {
	if sub == "" {
		return "", nil
	}
	if containsControlChar(sub) {
		return "", errors.New("subpath contains control characters")
	}
	if strings.Contains(sub, "\\") {
		return "", errors.New("subpath must not contain backslashes")
	}
	if strings.HasPrefix(sub, "/") {
		return "", errors.New("subpath must be relative")
	}
	for _, seg := range strings.Split(sub, "/") {
		if seg == ".." {
			return "", errors.New("path traversal ('..') is forbidden")
		}
	}
	cleaned := path.Clean(sub)
	if cleaned == "." {
		return "", nil
	}
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return "", errors.New("path traversal ('..') is forbidden")
	}
	return cleaned, nil
}

func containsControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func hasGitRemoteHelperSyntax(s string) bool {
	// Git interprets "<helper>::<address>" as a remote helper if "::" appears
	// before any "/" (e.g. "ext::sh -c id", "fd::1/foo").
	idx := strings.Index(s, "::")
	if idx < 0 {
		return false
	}
	slashIdx := strings.IndexByte(s, '/')
	return slashIdx < 0 || idx < slashIdx
}

func hasUnsafePathChars(rawPath string) bool {
	decoded, err := url.PathUnescape(rawPath)
	if err != nil {
		return true
	}
	if containsControlChar(decoded) || strings.Contains(decoded, "\\") {
		return true
	}
	for _, seg := range strings.Split(decoded, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

// buildCloneArgs constructs the hardened git clone argument list.
// Security flags are passed before the clone subcommand so they govern
// both transport negotiation and initial checkout.
func buildCloneArgs(target *Target, destDir string) []string {
	args := []string{
		"-c", "core.hooksPath=/dev/null",
		"-c", "core.fsmonitor=false",
		"-c", "filter.lfs.smudge=",
		"-c", "filter.lfs.process=",
		"-c", "filter.lfs.required=false",
		"-c", "protocol.file.allow=never",
		"-c", "protocol.ext.allow=never",
		"-c", "submodule.recurse=false",
		"clone",
		"--depth=1",
		"--no-tags",
		"--single-branch",
	}
	if target.Ref != "" {
		args = append(args, "--branch", target.Ref)
	}
	args = append(args, "--", target.CloneURL, destDir)
	return args
}

// Fetch safely parses and shallow-clones a remote Git repository into a temporary
// directory using hardened git flags that block hooks, fsmonitor, LFS filters,
// file:// and ext:: protocols, and argument injection.
func Fetch(ctx context.Context, raw string) (*Fetched, error) {
	target, err := ParseURL(raw)
	if err != nil {
		// A parser error may embed the entire input, even if the URL
		// could not be decoded well enough to redact its components.
		if strings.ContainsAny(raw, "@?#") {
			return nil, errors.New("invalid remote URL, repository or subpath")
		}
		return nil, err
	}
	return fetchTarget(ctx, target)
}

func fetchTarget(ctx context.Context, target *Target) (*Fetched, error) {
	if target == nil || target.CloneURL == "" {
		return nil, errors.New("empty clone target")
	}
	if strings.HasPrefix(target.CloneURL, "-") {
		return nil, fmt.Errorf("invalid clone URL %q: leading dash is forbidden", target.CloneURL)
	}
	if target.Ref != "" {
		if err := validateRef(target.Ref); err != nil {
			return nil, fmt.Errorf("invalid ref %q: %w", target.Ref, err)
		}
	}
	if target.Subpath != "" {
		cleaned, err := validateSubpath(target.Subpath)
		if err != nil {
			return nil, fmt.Errorf("invalid subpath %q: %w", target.Subpath, err)
		}
		target.Subpath = cleaned
	}

	tmpDir, err := os.MkdirTemp("", "baitbox-remote-*")
	if err != nil {
		return nil, fmt.Errorf("create temp clone directory: %w", err)
	}

	cleanup := func() error {
		return os.RemoveAll(tmpDir)
	}

	// Resolve symlinks on tmpDir (e.g. /var -> /private/var on macOS) so
	// containment checks compare canonical paths.
	resolvedRoot, err := filepath.EvalSymlinks(tmpDir)
	if err != nil {
		_ = cleanup()
		return nil, fmt.Errorf("resolve temp clone directory: %w", err)
	}

	args := buildCloneArgs(target, resolvedRoot)
	cmd := exec.CommandContext(ctx, "git", args...)
	// Keep host credentials and Git configuration out of clone helpers.
	home, err := os.MkdirTemp("", "baitbox-git-home-*")
	if err != nil {
		_ = cleanup()
		return nil, err
	}
	defer os.RemoveAll(home)
	cmd.Dir = home
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + home, "USERPROFILE=" + home,
		"TMPDIR=" + home, "TMP=" + home, "TEMP=" + home,
		"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull,
		"GIT_TERMINAL_PROMPT=0", "GIT_LFS_SKIP_SMUDGE=1",
		"GIT_SSH_COMMAND=ssh -F none -o BatchMode=yes -o IdentityAgent=none -o IdentityFile=none -o UserKnownHostsFile=none",
	}
	if root := os.Getenv("SystemRoot"); root != "" {
		cmd.Env = append(cmd.Env, "SystemRoot="+root)
	}
	procgroup.Prepare(cmd)
	cmd.WaitDelay = 250 * time.Millisecond
	// Git stderr may contain credentials, server-controlled text and
	// unbounded progress output. Keep only the local process status.
	err = cmd.Run()
	// On Windows taskkill requires a live parent and is only used on cancellation.
	if cmd.Process != nil && runtime.GOOS != "windows" {
		_ = cmd.Cancel()
	}
	if err != nil {
		_ = cleanup()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("git clone failed, check repository access and ref: %w", err)
	}

	scanPath, err := resolveContainedPath(resolvedRoot, target.Subpath)
	if err != nil {
		_ = cleanup()
		return nil, err
	}

	return &Fetched{
		RootDir:  resolvedRoot,
		ScanPath: scanPath,
		Cleanup:  cleanup,
	}, nil
}

// resolveContainedPath resolves subpath inside rootDir and guarantees that
// neither lexical traversal nor symlinks escape rootDir.
func resolveContainedPath(rootDir, subpath string) (string, error) {
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return "", fmt.Errorf("resolve root dir: %w", err)
	}
	canonRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return "", fmt.Errorf("canonicalize root dir: %w", err)
	}

	if subpath == "" {
		return canonRoot, nil
	}

	cleanedSub, err := validateSubpath(subpath)
	if err != nil {
		return "", fmt.Errorf("invalid subpath %q: %w", subpath, err)
	}

	candidate := filepath.Join(canonRoot, filepath.FromSlash(cleanedSub))

	// First verify lexical containment before touching the filesystem.
	if !isWithinDir(canonRoot, candidate) {
		return "", fmt.Errorf("subpath %q escapes repository root", subpath)
	}

	if _, err := os.Lstat(candidate); err != nil {
		return "", fmt.Errorf("subpath %q not found in cloned repository: %w", subpath, err)
	}

	// Resolve all symlinks along candidate and verify canonical containment.
	canonCandidate, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		return "", fmt.Errorf("resolve subpath %q: %w", subpath, err)
	}

	if !isWithinDir(canonRoot, canonCandidate) {
		return "", fmt.Errorf("subpath %q escapes repository root via symlink", subpath)
	}

	return canonCandidate, nil
}

func isWithinDir(base, target string) bool {
	rel, err := filepath.Rel(base, target)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return false
	}
	return true
}
