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

func TakeSnapshot(v *vault.Vault) (*Snapshot, error) {
	root, err := os.OpenRoot(v.RootDir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	s := &Snapshot{Files: make(map[string]FileState)}
	err = fs.WalkDir(root.FS(), ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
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
			f, err := root.Open(filepath.FromSlash(name))
			if err != nil {
				return err
			}
			defer f.Close()
			h := sha256.New()
			if _, err = io.Copy(h, f); err != nil {
				return err
			}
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
		case old.SHA256 != current.SHA256 || old.Size != current.Size || old.Mode != current.Mode || !old.ModTime.Equal(current.ModTime):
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
