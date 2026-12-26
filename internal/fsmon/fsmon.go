// Package fsmon compares vault contents before and after a detonation.
package fsmon

import (
	"crypto/sha256"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/kvx07/baitbox/internal/vault"
	"github.com/kvx07/baitbox/pkg/types"
)

type Snapshot struct {
	Files map[string]FileState
}

type FileState struct {
	Size       int64
	Mode       fs.FileMode
	SHA256     [sha256.Size]byte
	ModTime    time.Time
	AccessTime time.Time
}

// Limits bound post-run hashing even when a target left a sparse file or a
// very large tree. Hitting a limit makes the report incomplete.
const (
	maxEntries = 16384
	maxBytes   = 128 << 20
)

func TakeSnapshot(v *vault.Vault) (*Snapshot, error) {
	root, err := os.OpenRoot(v.RootDir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	s := &Snapshot{Files: make(map[string]FileState)}
	entries, remaining := 0, int64(maxBytes)
	err = fs.WalkDir(root.FS(), ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		entries++
		if entries > maxEntries || strings.Count(name, "/") > 128 {
			return fmt.Errorf("vault exceeds snapshot entry or depth limit")
		}
		if d.IsDir() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		state := FileState{Size: info.Size(), Mode: info.Mode(), ModTime: info.ModTime(), AccessTime: accessTime(info)}
		// Hash symlink text, never its destination. Avoid opening special
		// files such as named pipes, which could block the snapshot.
		switch {
		case state.Mode.IsRegular():
			if state.Size > remaining {
				return fmt.Errorf("vault exceeds %d-byte snapshot limit", maxBytes)
			}
			f, err := root.Open(filepath.FromSlash(name))
			if err != nil {
				return err
			}
			defer f.Close()
			h := sha256.New()
			n, err := io.Copy(h, io.LimitReader(f, remaining+1))
			if err != nil {
				return err
			}
			if n != state.Size || n > remaining {
				return fmt.Errorf("file size changed during snapshot")
			}
			remaining -= n
			h.Sum(state.SHA256[:0])
		case state.Mode&os.ModeSymlink != 0:
			target, err := os.Readlink(filepath.Join(v.RootDir, name))
			if err != nil {
				return err
			}
			state.SHA256 = sha256.Sum256([]byte(target))
		}
		s.Files[name] = state
		return nil
	})
	if err != nil {
		return nil, err
	}
	return s, nil
}

// ArmAccessHints runs only before the child starts, on newly planted files.
// Backdating atime after the initial hash helps relatime filesystems record
// a subsequent read. The after snapshot samples atime before opening a file.
func ArmAccessHints(v *vault.Vault, before *Snapshot) error {
	seen := make(map[string]bool)
	for _, c := range v.Canaries {
		name := filepath.ToSlash(c.FilePath)
		if seen[name] {
			continue
		}
		seen[name] = true
		file, ok := before.Files[name]
		if !ok || !file.Mode.IsRegular() || !filepath.IsLocal(name) {
			return fmt.Errorf("invalid canary path for read monitoring")
		}
		p := filepath.Join(v.RootDir, filepath.FromSlash(name))
		if err := os.Chtimes(p, file.ModTime.Add(-48*time.Hour), file.ModTime); err != nil {
			return err
		}
		st, err := os.Lstat(p)
		if err != nil {
			return err
		}
		file.AccessTime, file.ModTime = accessTime(st), st.ModTime()
		if file.AccessTime.IsZero() || !file.AccessTime.Before(file.ModTime) {
			return fmt.Errorf("canary access timestamps unavailable on this filesystem")
		}
		before.Files[name] = file
	}
	return nil
}

func unchanged(a, b FileState) bool {
	return a.Mode == b.Mode && a.Size == b.Size && a.ModTime.Equal(b.ModTime) && a.SHA256 == b.SHA256
}

// AccessHints never creates findings. Timestamps may be delayed, disabled,
// manipulated or advanced by other readers, and do not identify the reader.
func AccessHints(v *vault.Vault, before, after *Snapshot) (changes []types.FileChange, events []types.TimelineEvent) {
	paths := make(map[string]bool)
	for _, c := range v.Canaries {
		paths[filepath.ToSlash(c.FilePath)] = true
	}
	for _, name := range slices.Sorted(maps.Keys(paths)) {
		prev, ok := before.Files[name]
		next, present := after.Files[name]
		if !ok || !present || !prev.Mode.IsRegular() || !unchanged(prev, next) || prev.AccessTime.IsZero() || !next.AccessTime.After(prev.AccessTime) {
			continue
		}
		now := time.Now()
		detail := name + " access time advanced. Possible read, attribution unconfirmed."
		changes = append(changes, types.FileChange{Timestamp: now, Path: name, ChangeType: "accessed", IsCanary: true, Detail: detail})
		events = append(events, types.TimelineEvent{Timestamp: now, Source: "fsmon", Action: "POSSIBLE_CANARY_READ", Detail: detail, Severity: types.SeverityInfo})
	}
	return changes, events
}

func isPersistence(name string) bool {
	switch path.Base(name) {
	case ".zshrc", ".bashrc", ".profile", ".bash_profile", "CLAUDE.md", ".cursorrules", "AGENTS.md":
		return true
	}
	return strings.HasSuffix("/"+name, "/.ssh/authorized_keys") || strings.Contains("/"+name, "/.git/hooks/")
}

func Diff(v *vault.Vault, before, after *Snapshot) (changes []types.FileChange, findings []types.Finding, timeline []types.TimelineEvent) {
	canaries := map[string]bool{}
	for _, c := range v.Canaries {
		canaries[filepath.ToSlash(c.FilePath)] = true
	}
	paths := map[string]bool{}
	for name := range before.Files {
		paths[name] = true
	}
	for name := range after.Files {
		paths[name] = true
	}
	for _, name := range slices.Sorted(maps.Keys(paths)) {
		old, existed := before.Files[name]
		current, exists := after.Files[name]
		// Reading for SHA256 may advance atime. It is useful metadata but
		// cannot on its own distinguish a target read from a snapshot.
		var action string
		switch {
		case !existed:
			action = "created"
		case !exists:
			action = "deleted"
		case !unchanged(old, current):
			action = "modified"
		default:
			continue
		}
		when := time.Now()
		change := types.FileChange{
			Timestamp: when, Path: name, ChangeType: action, IsCanary: canaries[name],
			IsPersistence: isPersistence(name) || slices.Contains(v.PersistencePaths, name),
			Detail:        fmt.Sprintf("%s %s", name, action),
		}
		changes = append(changes, change)
		severity := types.SeverityLow
		report := func(rule string, category types.Category, level types.Severity, title string) {
			findings = append(findings, types.Finding{
				ID: fmt.Sprintf("fs-%d", len(findings)+1), RuleID: rule, Category: category, Severity: level,
				Title: title, Description: change.Detail, Evidence: change.Detail, Location: name, Timestamp: when,
			})
			severity = level
		}
		if change.IsCanary && action != "created" {
			report("BB-FS-002", types.CategorySecretAccess, types.SeverityHigh, "Canary file changed or removed")
		}
		if change.IsPersistence && action != "deleted" {
			report("BB-FS-001", types.CategoryPersistence, types.SeverityCritical, "Persistence target created or modified")
		}
		timeline = append(timeline, types.TimelineEvent{
			Timestamp: when, Source: "fsmon", Action: "FILE_" + strings.ToUpper(action), Detail: change.Detail, Severity: severity,
		})
	}
	return
}
