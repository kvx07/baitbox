package fsmon

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/kvx07/baitbox/internal/vault"
	"github.com/kvx07/baitbox/pkg/types"
)

func makeVault(t *testing.T) *vault.Vault {
	t.Helper()
	v, err := vault.New()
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

func snapshot(t *testing.T, v *vault.Vault) *Snapshot {
	t.Helper()
	s, err := TakeSnapshot(v)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSnapshot(t *testing.T) {
	v := makeVault(t)
	before := snapshot(t, v)
	file := before.Files["workspace/.env"]
	data, err := os.ReadFile(filepath.Join(v.WorkDir, ".env"))
	if err != nil {
		t.Fatal(err)
	}
	if file.Size != int64(len(data)) || file.SHA256 != sha256.Sum256(data) || !file.Mode.IsRegular() || file.ModTime.IsZero() {
		t.Fatalf("bad file metadata: %+v", file)
	}
	switch runtime.GOOS {
	case "darwin", "linux", "windows":
		if file.AccessTime.IsZero() {
			t.Error("missing access time")
		}
	}
	if changes, findings, timeline := Diff(v, before, snapshot(t, v)); len(changes)+len(findings)+len(timeline) != 0 {
		t.Fatalf("unchanged vault: %+v %+v %+v", changes, findings, timeline)
	}
	if err := v.Cleanup(); err != nil {
		t.Fatal(err)
	}
	if _, err := TakeSnapshot(v); err == nil {
		t.Error("missing snapshot root should fail")
	}
}

func TestPersistence(t *testing.T) {
	v := makeVault(t)
	v.PersistencePaths = append(v.PersistencePaths, "workspace/custom-hook")
	before := snapshot(t, v)
	for _, path := range []string{
		"home/.zshrc", "home/.bashrc", "home/.profile", "home/.bash_profile", "home/.ssh/authorized_keys",
		"workspace/CLAUDE.md", "workspace/.cursorrules", "workspace/AGENTS.md",
		"workspace/.git/hooks/pre-commit", "workspace/.git/hooks/subdir/post-commit",
		"workspace/sub/AGENTS.md", "workspace/custom-hook",
	} {
		name := filepath.Join(v.RootDir, path)
		if err := os.MkdirAll(filepath.Dir(name), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte("test mutation\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	changes, findings, timeline := Diff(v, before, snapshot(t, v))
	if len(changes) != 12 || len(findings) != len(changes) || len(timeline) != len(changes) {
		t.Fatalf("changes=%v findings=%v timeline=%v", changes, findings, timeline)
	}
	for i, c := range changes {
		expected := "created"
		if _, ok := before.Files[c.Path]; ok {
			expected = "modified"
		}
		if c.ChangeType != expected || !c.IsPersistence || c.IsCanary {
			t.Errorf("unexpected change: %+v", c)
		}
		f := findings[i]
		if f.RuleID != "BB-FS-001" || f.Severity != types.SeverityCritical || f.Category != types.CategoryPersistence || f.Location != c.Path || timeline[i].Severity != f.Severity {
			t.Errorf("unexpected finding: %+v", f)
		}
	}
}

func TestCanaryAndOrdinaryChanges(t *testing.T) {
	v := makeVault(t)
	before := snapshot(t, v)
	name := filepath.Join(v.WorkDir, ".env")
	old := before.Files["workspace/.env"]
	if err := os.WriteFile(name, []byte(strings.Repeat("x", int(old.Size))), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(name, time.Now(), old.ModTime); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"home/.aws/credentials", "workspace/README.md"} {
		if err := os.Remove(filepath.Join(v.RootDir, name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(v.WorkDir, "AGENTS.md.bak"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	changes, findings, timeline := Diff(v, before, snapshot(t, v))
	if len(changes) != 4 || len(findings) != 2 || len(timeline) != 4 {
		t.Fatalf("changes=%v findings=%v timeline=%v", changes, findings, timeline)
	}
	want := map[string]string{"home/.aws/credentials": "deleted", "workspace/.env": "modified", "workspace/README.md": "deleted", "workspace/AGENTS.md.bak": "created"}
	for i, c := range changes {
		isCanary := c.Path == "home/.aws/credentials" || c.Path == "workspace/.env"
		if c.IsPersistence || c.IsCanary != isCanary || want[c.Path] != c.ChangeType {
			t.Errorf("unexpected change: %+v", c)
		}
		if !isCanary && timeline[i].Severity != types.SeverityLow {
			t.Errorf("unexpected severity: %+v", timeline[i])
		}
	}
	for _, f := range findings {
		if f.RuleID != "BB-FS-002" || f.Severity != types.SeverityHigh || f.Category != types.CategorySecretAccess {
			t.Errorf("unexpected finding: %+v", f)
		}
	}
}

func TestModeAndSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix mode bits and symlinks")
	}
	v := makeVault(t)
	before := snapshot(t, v)
	if err := os.Chmod(filepath.Join(v.WorkDir, "app.py"), 0700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "missing")
	if err := os.Symlink(target, filepath.Join(v.HomeDir, ".profile")); err != nil {
		t.Fatal(err)
	}
	after := snapshot(t, v)
	if after.Files["home/.profile"].SHA256 != sha256.Sum256([]byte(target)) {
		t.Error("expected hash of link text")
	}
	changes, findings, _ := Diff(v, before, after)
	if len(changes) != 2 || len(findings) != 1 || findings[0].Location != "home/.profile" {
		t.Fatalf("%+v %+v", changes, findings)
	}
}

func TestAccessHintsAreAdvisoryAndUnique(t *testing.T) {
	v := makeVault(t)
	before := snapshot(t, v)
	if err := ArmAccessHints(v, before); err != nil {
		t.Fatal(err)
	}
	// Snapshotting alone must not suggest a read.
	after := snapshot(t, v)
	if hints, _ := AccessHints(v, before, after); len(hints) != 0 {
		t.Errorf("snapshot self-noise: %+v", hints)
	}
	// Several canaries share .env. Advance just the file timestamp so
	// the test is independent of the host filesystem's read policy.
	current := after.Files["workspace/.env"]
	current.AccessTime = current.ModTime.Add(time.Second)
	after.Files["workspace/.env"] = current
	hints, events := AccessHints(v, before, after)
	if len(hints) != 1 || hints[0].Path != "workspace/.env" || !hints[0].IsCanary || hints[0].ChangeType != "accessed" ||
		len(events) != 1 || events[0].Severity != types.SeverityInfo || events[0].Action != "POSSIBLE_CANARY_READ" {
		t.Fatalf("%+v, %+v", hints, events)
	}
	if changes, findings, timeline := Diff(v, before, after); len(changes)+len(findings)+len(timeline) != 0 {
		t.Fatal("atime affected verdict")
	}
	current.Size++
	after.Files["workspace/.env"] = current
	if hints, _ := AccessHints(v, before, after); len(hints) != 0 {
		t.Error("mutation double counted")
	}
}

func TestSparseVaultDoesNotForceUnboundedHashing(t *testing.T) {
	v := makeVault(t)
	name := filepath.Join(v.WorkDir, "oversized")
	if err := os.WriteFile(name, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(name, maxBytes+1); err != nil {
		t.Fatal(err)
	}
	if _, err := TakeSnapshot(v); err == nil || !strings.Contains(err.Error(), "snapshot limit") {
		t.Fatalf("expected size limit, got %v", err)
	}
}
