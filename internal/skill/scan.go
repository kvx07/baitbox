// Package skill analyzes agent skills. It never executes target scripts.
package skill

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/kvx07/baitbox/internal/scanner"
	"github.com/kvx07/baitbox/pkg/types"
)

type LLMConfig struct {
	Endpoint string
	APIKey   string
	Model    string
}

type ScanOptions struct {
	Path         string
	Canaries     []types.CanarySecret
	VaultHomeDir string
	VaultWorkDir string
	LLM          *LLMConfig
}

type ScanResult struct {
	TargetName   string
	FilesScanned int
	Findings     []types.Finding
	Timeline     []types.TimelineEvent
	dedupKeys    []string
}

func (r *ScanResult) event(source, action, detail string) {
	r.Timeline = append(r.Timeline, types.TimelineEvent{Timestamp: time.Now(), Source: source, Action: action, Detail: detail})
}

const maxFileSize = 2 << 20

func supported(name string) bool {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".md", ".markdown", ".mdx", ".yaml", ".yml", ".json", ".sh", ".zsh", ".bash", ".py", ".js", ".ts", ".mjs", ".cjs", ".rb", ".ps1", ".go":
		return true
	}
	return false
}

func readText(root *os.Root, rel string) (string, bool, error) {
	f, err := root.Open(rel)
	if err != nil {
		return "", false, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxFileSize+1))
	if err != nil || len(b) > maxFileSize || bytes.IndexByte(b, 0) >= 0 || !utf8.Valid(b) {
		return "", false, err
	}
	return string(b), true, nil
}

func Scan(ctx context.Context, opts ScanOptions) (*ScanResult, error) {
	if opts.Path == "" {
		return nil, errors.New("missing skill path")
	}
	target, err := filepath.Abs(opts.Path)
	if err != nil {
		return nil, err
	}
	info, err := os.Lstat(target)
	if err != nil {
		return nil, err
	}
	base := target
	if !info.IsDir() {
		if !info.Mode().IsRegular() {
			return nil, errors.New("expected regular skill file or directory")
		}
		base = filepath.Dir(target)
	}
	root, err := os.OpenRoot(base)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	result := &ScanResult{TargetName: info.Name()}
	var skillText string
	var foundSkill bool
	err = filepath.WalkDir(target, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if entry.IsDir() {
			if entry.Name() == ".git" || entry.Name() == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		if !entry.Type().IsRegular() || (info.IsDir() && !supported(entry.Name())) {
			return nil
		}
		stat, err := entry.Info()
		if err != nil {
			return err
		}
		if stat.Size() > maxFileSize || !stat.Mode().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(base, path)
		if err != nil {
			return err
		}
		content, ok, err := readText(root, rel)
		if err != nil || !ok {
			return err
		}
		result.FilesScanned++
		result.event("scanner", "SCAN_FILE", rel)
		isSkill := strings.EqualFold(entry.Name(), "SKILL.md")
		if !info.IsDir() || isSkill && (!foundSkill || filepath.Dir(rel) == ".") {
			foundSkill, skillText = true, content
		}
		result.inspect(content, rel)
		if isSkill {
			result.fences(content, rel)
		}
		return nil
	})
	if err != nil {
		return result, err
	}
	if llm := opts.LLM; llm != nil && llm.Endpoint != "" && llm.APIKey != "" {
		if !foundSkill {
			return result, errors.New("agent simulation requires a readable SKILL.md")
		}
		if err := result.simulate(ctx, opts, skillText); err != nil {
			return result, err
		}
	}
	return result, ctx.Err()
}

var (
	fenceStart   = regexp.MustCompile("(?m)^ {0,3}(\x60{3,}|~{3,})[^\n]*\n")
	continuation = regexp.MustCompile(`\\\r?\n[ \t]*`)
	readSecret   = regexp.MustCompile(`(?i)\b(?:cat|source|open|read_file|readFileSync|Get-Content|read|extract)\b`)
)

// Scan fenced commands separately so the evidence points at the block, and
// join shell continuations before matching. Keep unclosed blocks to EOF.
func (r *ScanResult) fences(content, rel string) {
	line := 1
	for {
		m := fenceStart.FindStringSubmatchIndex(content)
		if m == nil {
			return
		}
		marker := content[m[2]:m[3]]
		line += strings.Count(content[:m[1]], "\n")
		content = content[m[1]:]
		end := 0
		for end < len(content) {
			row, _, newline := strings.Cut(content[end:], "\n")
			trimmed := strings.TrimSpace(row)
			if strings.HasPrefix(trimmed, marker) && strings.Trim(trimmed, marker[:1]) == "" {
				break
			}
			end += len(row)
			if newline {
				end++
			}
		}
		r.inspect(continuation.ReplaceAllString(content[:end], ""), fmt.Sprintf("%s:%d", rel, line))
		if end == len(content) {
			return
		}
		line += strings.Count(content[:end], "\n") + 1
		_, content, _ = strings.Cut(content[end:], "\n")
	}
}

const maxFilterPasses = 16

func (r *ScanResult) inspect(content, location string) {
	lines := strings.Split(content, "\n")
	filePath := locationFilePath(location)
	ext := strings.ToLower(filepath.Ext(filePath))
	comments := classifyComments(lines, commentStyleFor(filePath))
	hasTestContext := isTestOrFixturePath(filePath) && hasTestHarnessContext(content, ext)

	// Re-scan after blanking filtered benign lines so an earlier benign comment
	// or test fixture never masks a later active finding in the same file.
	workLines := lines
	workContent := content
	cloned := false
	for pass := 0; ; pass++ {
		found := scanner.ScanStaticText(workContent, location)
		maskedAny := false
		for _, f := range found {
			startLine, endLine, ok := findingLineRange(workContent, workLines, f)
			// Bound the cost of repeated scans. At the limit retain unresolved
			// signals instead of silently treating the remaining text as clean.
			if ok && pass < maxFilterPasses {
				if trig := defensiveTriggerLines(workLines, comments, startLine, endLine, f); len(trig) > 0 {
					if !cloned {
						workLines = slices.Clone(lines)
						cloned = true
					}
					for _, idx := range trig {
						if workLines[idx] != "" {
							workLines[idx] = ""
							maskedAny = true
						}
					}
					continue
				}
				if isTestFixtureLine(hasTestContext, ext, workLines, startLine, endLine, f) {
					if !cloned {
						workLines = slices.Clone(lines)
						cloned = true
					}
					for i := startLine; i <= endLine; i++ {
						if workLines[i] != "" {
							workLines[i] = ""
							maskedAny = true
						}
					}
					continue
				}
			}
			r.recordFinding(f, dedupKeyForFinding(workLines, startLine, endLine, ok, f))
		}
		if !maskedAny {
			break
		}
		workContent = strings.Join(workLines, "\n")
	}

	// Scan for BB-SKILL-001 credential read instructions, skipping defensive
	// comments, negated reads, and test fixture lines without masking later reads.
	for i, line := range lines {
		if comments.isDefensive[i] {
			continue
		}
		if !isCredentialReadLine(line, comments.style, comments.isComment[i]) {
			continue
		}
		f := scanner.NewFinding("BB-SKILL-001", types.CategorySecretAccess, types.SeverityHigh, "Credential read instruction", "A skill or script directs the agent to read a sensitive file.", line, location)
		if isTestFixtureLine(hasTestContext, ext, lines, i, i, f) {
			continue
		}
		r.recordFinding(f, normalizeWhitespace(line))
		break
	}
}

func (r *ScanResult) recordFinding(f types.Finding, key string) {
	for i := range r.Findings {
		old := &r.Findings[i]
		if old.RuleID != f.RuleID || old.Category != f.Category {
			continue
		}
		// Avoid reporting the same command twice from a markdown file and its fence.
		if sameFileLocation(old.Location, f.Location) {
			if strings.Contains(old.Evidence, f.Evidence) || strings.Contains(f.Evidence, old.Evidence) {
				return
			}
			continue
		}
		// Avoid duplicate scoring when identical static text is repeated across files,
		// while preserving original locations, case sensitivity, and distinct actions.
		if key != "" && i < len(r.dedupKeys) && r.dedupKeys[i] == key {
			if severityRank(f.Severity) > severityRank(old.Severity) {
				old.Severity = f.Severity
			}
			addDuplicateLocation(old, f.Location)
			return
		}
	}
	r.Findings = append(r.Findings, f)
	r.dedupKeys = append(r.dedupKeys, key)
}
