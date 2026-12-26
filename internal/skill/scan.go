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
	"strconv"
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
	dedupIndex   map[findingKey]int
	dupTrackers  map[int]*dupTracker
	suppressions suppressionStats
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
		result.inspect(ctx, content, rel)
		if isSkill {
			result.fences(ctx, content, rel)
		}
		return ctx.Err()
	})
	result.finalizeStaticScan()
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
func (r *ScanResult) fences(ctx context.Context, content, rel string) {
	line := 1
	for {
		if ctx.Err() != nil {
			return
		}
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
		r.inspect(ctx, continuation.ReplaceAllString(content[:end], ""), fmt.Sprintf("%s:%d", rel, line))
		if end == len(content) {
			return
		}
		line += strings.Count(content[:end], "\n") + 1
		_, content, _ = strings.Cut(content[end:], "\n")
	}
}

const maxFilterPasses = 8

func (r *ScanResult) inspect(ctx context.Context, content, location string) {
	if ctx.Err() != nil {
		return
	}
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
		if ctx.Err() != nil {
			return
		}
		found := scanner.ScanStaticText(workContent, location)
		maskedAny := false
		for _, f := range found {
			startLine, endLine, ok := findingLineRange(workContent, location, workLines, f)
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
					r.suppressions.add("defensive_comment", f.RuleID)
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
					r.suppressions.add("test_fixture", f.RuleID)
					// Sweep remaining single-line benign fixture copies of the same
					// evidence in one pass to bound whole-file rescans.
					if startLine == endLine && f.Evidence != "" {
						needle := f.Evidence
						if f.RuleID == "BB-UNI-002" {
							if unquoted, err := strconv.Unquote(needle); err == nil && unquoted != "" {
								needle = unquoted
							}
						}
						for i := endLine + 1; i < len(workLines); i++ {
							if i&63 == 0 && ctx.Err() != nil {
								return
							}
							if workLines[i] != "" && strings.Contains(workLines[i], needle) &&
								isTestFixtureLine(hasTestContext, ext, workLines, i, i, f) {
								workLines[i] = ""
								r.suppressions.add("test_fixture", f.RuleID)
							}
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

	// Scan for BB-SKILL-001 credential read instructions across the whole file,
	// tracking distinct secret targets so an identical opening read cannot mask
	// a distinct later target.
	seenTargets := make(map[string]struct{}, 2)
	for i, line := range lines {
		if i&63 == 0 && ctx.Err() != nil {
			return
		}
		if !readSecret.MatchString(line) || !scanner.TargetsSecret(line) {
			continue
		}
		if isDefensiveCommentLine(lines, comments, i) {
			r.suppressions.add("defensive_comment", "BB-SKILL-001")
			continue
		}
		if !isCredentialReadLine(line, comments.style, comments.isComment[i]) {
			r.suppressions.add("negated_read", "BB-SKILL-001")
			continue
		}
		f := scanner.NewFinding("BB-SKILL-001", types.CategorySecretAccess, types.SeverityHigh, "Credential read instruction", "A skill or script directs the agent to read a sensitive file.", line, location)
		if isTestFixtureLine(hasTestContext, ext, lines, i, i, f) {
			r.suppressions.add("test_fixture", "BB-SKILL-001")
			continue
		}
		target := extractSecretTarget(line)
		if _, exists := seenTargets[target]; exists {
			continue
		}
		seenTargets[target] = struct{}{}
		r.recordFinding(f, normalizeActionText(line))
	}
}

func (r *ScanResult) recordFinding(f types.Finding, key string) {
	if r.dedupIndex == nil {
		r.dedupIndex = make(map[findingKey]int)
		r.dupTrackers = make(map[int]*dupTracker)
	}
	candFile := locationFilePath(f.Location)
	if key != "" {
		fk := findingKey{ruleID: f.RuleID, category: f.Category, action: key}
		if idx, exists := r.dedupIndex[fk]; exists {
			old := &r.Findings[idx]
			if severityRank(f.Severity) > severityRank(old.Severity) {
				old.Severity = f.Severity
			}
			tr := r.dupTrackers[idx]
			if _, seen := tr.seenFiles[candFile]; seen {
				return
			}
			tr.seenFiles[candFile] = struct{}{}
			tr.dupLocs = append(tr.dupLocs, candFile)
			r.suppressions.add("duplicate_static", f.RuleID)
			return
		}
		idx := len(r.Findings)
		r.Findings = append(r.Findings, f)
		r.dedupIndex[fk] = idx
		r.dupTrackers[idx] = &dupTracker{
			origFile:  candFile,
			seenFiles: map[string]struct{}{candFile: {}},
		}
		return
	}
	r.Findings = append(r.Findings, f)
}

func (r *ScanResult) finalizeStaticScan() {
	for idx, tr := range r.dupTrackers {
		if len(tr.dupLocs) == 0 {
			continue
		}
		f := &r.Findings[idx]
		if f.Metadata == nil {
			f.Metadata = make(map[string]string, 2)
		}
		f.Metadata["duplicate_locations"] = strings.Join(tr.dupLocs, ", ")
		f.Metadata["occurrences"] = strconv.Itoa(1 + len(tr.dupLocs))
	}
	if detail, meta := r.suppressions.summary(); detail != "" {
		r.Timeline = append(r.Timeline, types.TimelineEvent{
			Timestamp: time.Now(),
			Source:    "scanner",
			Action:    "SUPPRESSION_SUMMARY",
			Detail:    detail,
			Metadata:  meta,
		})
	}
}
