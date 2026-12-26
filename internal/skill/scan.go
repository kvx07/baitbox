// Package skill analyzes agent skills. It never executes target scripts.
package skill

import (
	"bytes"
	"context"
	"errors"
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

	"github.com/kvx07/baitbox/pkg/types"
)

type LLMConfig struct {
	Endpoint string
	APIKey   string
	Model    string
}

type ScanOptions struct {
	ReportPaths  []string // local baseline and output artifacts; never scan reports as input
	Path         string
	Canaries     []types.CanarySecret
	VaultHomeDir string
	VaultWorkDir string
	LLM          *LLMConfig
}

type ScanResult struct {
	TargetName string
	types.Coverage
	Findings     []types.Finding
	Timeline     []types.TimelineEvent
	fileHits     map[physicalKey][]physicalSpan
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
	case ".md", ".markdown", ".mdx", ".yaml", ".yml", ".json", ".sh", ".zsh", ".bash", ".py", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs", ".rb", ".ps1", ".go":
		return true
	}
	return false
}

func readText(root *os.Root, rel string) (string, string, error) {
	f, err := root.Open(rel)
	if err != nil {
		return "", "", err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxFileSize+1))
	switch {
	case err != nil:
		return "", "", err
	case len(b) > maxFileSize:
		return "", "size_limit", nil
	case bytes.IndexByte(b, 0) >= 0:
		return "", "binary", nil
	case !utf8.Valid(b):
		return "", "invalid_utf8", nil
	}
	return string(b), "", nil
}

var ErrNoScannableFiles = errors.New("no eligible text files were scanned")

func (r *ScanResult) skip(reason string) {
	if r.SkippedByReason == nil {
		r.SkippedByReason = make(map[string]int)
	}
	r.SkippedByReason[reason]++
	if reason == "excluded_directory" {
		r.DirectoriesSkipped++
	} else {
		r.FilesSkipped++
	}
}

// Report exclusions refer to individual directory entries. Another hard
// link to the same inode is still an independent source file.
type reportEntry struct {
	file, parent os.FileInfo
	name         string
}

type reportFiles []reportEntry

func localReports(paths []string) reportFiles {
	var files reportFiles
	for _, path := range paths {
		if path == "" {
			continue
		}
		real, err := filepath.EvalSymlinks(path)
		if err != nil {
			continue
		}
		f, err := os.Stat(real)
		if err != nil {
			continue
		}
		parent, err := os.Stat(filepath.Dir(real))
		if err == nil {
			files = append(files, reportEntry{f, parent, filepath.Base(real)})
		}
	}
	return files
}

func (files reportFiles) contains(path string, info os.FileInfo) bool {
	for _, r := range files {
		if !os.SameFile(r.file, info) || !strings.EqualFold(info.Name(), r.name) {
			continue
		}
		dir := filepath.Dir(path)
		parent, err := os.Stat(dir)
		if err != nil || !os.SameFile(parent, r.parent) {
			continue
		}
		if info.Name() == r.name {
			return true
		}
		// Only an alias or hard link needs a directory listing. If the
		// exact report name exists as a separate entry, keep this input.
		entries, err := os.ReadDir(dir)
		if err == nil && !slices.ContainsFunc(entries, func(e os.DirEntry) bool { return e.Name() == r.name }) {
			return true
		}
	}
	return false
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
	reports := localReports(opts.ReportPaths)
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
				result.skip("excluded_directory")
				return filepath.SkipDir
			}
			return nil
		}
		if !entry.Type().IsRegular() {
			result.skip("non_regular")
			return nil
		}
		if info.IsDir() && !supported(entry.Name()) {
			result.skip("unsupported_extension")
			return nil
		}
		stat, err := entry.Info()
		if err != nil {
			return err
		}
		if !stat.Mode().IsRegular() {
			result.skip("non_regular")
			return nil
		}
		if reports.contains(path, stat) {
			result.skip("report_artifact")
			return nil
		}
		if stat.Size() > maxFileSize {
			result.skip("size_limit")
			return nil
		}
		rel, err := filepath.Rel(base, path)
		if err != nil {
			return err
		}
		content, reason, err := readText(root, rel)
		if err != nil {
			return err
		}
		if reason != "" {
			result.skip(reason)
			return nil
		}
		result.event("scanner", "SCAN_FILE", rel)
		isSkill := strings.EqualFold(entry.Name(), "SKILL.md")
		if !info.IsDir() || isSkill && (!foundSkill || filepath.Dir(rel) == ".") {
			foundSkill, skillText = true, content
		}
		// Every Markdown file can carry commands in fenced blocks. Record
		// physical spans so a block action also seen in the whole-file pass
		// is reported once at its own line.
		markdown := isMarkdown(rel)
		if markdown {
			result.fileHits = make(map[physicalKey][]physicalSpan)
		}
		result.inspect(ctx, content, rel, 0, "")
		if markdown {
			result.fences(ctx, content, rel)
			result.fileHits = nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		result.FilesScanned++
		return nil
	})
	result.finalizeStaticScan()
	if err != nil {
		return result, err
	}
	if result.FilesScanned == 0 {
		return result, ErrNoScannableFiles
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

func isMarkdown(name string) bool {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".md", ".markdown", ".mdx":
		return true
	}
	return false
}

var (
	// List items and other containers indent their fences, so accept any
	// leading blanks. The info string is captured for the block language.
	fenceStart   = regexp.MustCompile("(?m)^[ \t]*(\x60{3,}|~{3,})([^\n]*)\n")
	continuation = regexp.MustCompile(`\\\r?\n[ \t]*`)
	readSecret   = regexp.MustCompile(`(?i)\b(?:cat|source|open|read_file|readFile(?:Sync)?|createReadStream|(?:File|IO)\.(?:binread|readlines|foreach)|Get-Content|read|extract)\b`)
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
		marker, infoText := content[m[2]:m[3]], content[m[4]:m[5]]
		line += strings.Count(content[:m[1]], "\n")
		content = content[m[1]:]
		if marker[0] == '`' && strings.ContainsRune(infoText, '`') {
			// A backtick in the info string makes this an inline code span
			// such as ```name``` in prose, not the start of a block.
			continue
		}
		end := 0
		for end < len(content) {
			if ctx.Err() != nil {
				return
			}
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
		r.inspect(ctx, content[:end], rel, line, fenceLanguage(infoText))
		if end == len(content) {
			return
		}
		line += strings.Count(content[:end], "\n") + 1
		_, content, _ = strings.Cut(content[end:], "\n")
	}
}

const maxFilterPasses = 8

// A single scanner pass inspects immutable strings only. It has no context
// API, and splitting the input would miss multiline matches. For larger
// inputs let cancellation stop the caller while that one pass finishes.
// Bound outstanding work across concurrent or repeatedly cancelled scans.
var scanSlots = make(chan struct{}, 4)

func scanStatic(ctx context.Context, text, location string, syn blockSyntax) []types.Finding {
	scan := syn.scanner()
	if ctx.Done() == nil || len(text) < 16<<10 {
		return scan(text, location)
	}
	select {
	case <-ctx.Done():
		return nil
	case scanSlots <- struct{}{}:
	}
	done := make(chan []types.Finding, 1)
	go func() {
		defer func() { <-scanSlots }()
		if ctx.Err() == nil {
			done <- scan(text, location)
		}
	}()
	select {
	case <-ctx.Done():
		return nil
	case found := <-done:
		return found
	}
}

// A positive fenceLine marks a Markdown block starting on that line, and
// lang is the normalized first token of its info string.
func (r *ScanResult) inspect(ctx context.Context, content, location string, fenceLine int, lang string) {
	if ctx.Err() != nil {
		return
	}
	ext := strings.ToLower(filepath.Ext(location))
	codeExt := ext
	if fenceLine > 0 {
		codeExt = fenceExt[lang]
	}
	src := newSource(ctx, content, location, codeExt, fenceLine)
	if src == nil || ctx.Err() != nil {
		return
	}
	var syn blockSyntax
	if (ext == ".md" || ext == ".mdx") && (lang == "" || proseFence[lang]) {
		maskNavigationRows(src)
	}
	if fenceLine > 0 {
		syn = fenceSyntax(ctx, lang, location, src)
		if ctx.Err() != nil {
			return
		}
	}
	src.syntax = syn
	lines := src.lines
	comments := classifyComments(ctx, lines, commentStyleFor("block"+codeExt))
	if ctx.Err() != nil {
		return
	}
	hasTestContext := isTestOrFixturePath(filepath.ToSlash(location)) && hasTestHarnessContext(src.content, ext)

	// Re-scan after blanking filtered benign lines so an earlier benign comment
	// or test fixture never masks a later active finding in the same file.
	baseLines := lines
	workContent := src.content
	if len(syn.masks) > 0 {
		workContent = applyMasks(src.content, syn.masks)
		baseLines = strings.Split(workContent, "\n")
	}
	workLines := baseLines
	cloned := false
	for pass := 0; ; pass++ {
		if ctx.Err() != nil {
			return
		}
		found := scanStatic(ctx, workContent, location, syn)
		if ctx.Err() != nil {
			return
		}
		maskedAny := false
		// Keep byte offsets stable across passes. Even a multibyte character
		// on a filtered line is replaced by the same number of bytes.
		mask := func(i int) {
			if !cloned {
				workLines = slices.Clone(baseLines)
				cloned = true
			}
			if baseLines[i] != "" && workLines[i] == baseLines[i] {
				workLines[i] = strings.Repeat(" ", len(baseLines[i]))
				maskedAny = true
			}
		}
		for _, f := range found {
			if ctx.Err() != nil {
				return
			}
			span, ok := src.span(ctx, workContent, &f)
			startLine, endLine := span.first, span.last
			// Bound the cost of repeated scans. At the limit retain unresolved
			// signals instead of silently treating the remaining text as clean.
			if ok && pass < maxFilterPasses {
				if trig := defensiveTriggerLines(lines, comments, startLine, endLine, f); len(trig) > 0 {
					for _, idx := range trig {
						mask(idx)
					}
					r.suppressions.add("defensive_comment", f.RuleID)
					continue
				}
				if isTestFixtureLine(hasTestContext, ext, lines, startLine, endLine, f) {
					for i := startLine; i <= endLine; i++ {
						mask(i)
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
								isTestFixtureLine(hasTestContext, ext, lines, i, i, f) {
								mask(i)
								r.suppressions.add("test_fixture", f.RuleID)
							}
						}
					}
					continue
				}
			}
			if ok {
				if len(syn.masks) > 0 && hasMaskedByte(syn.masks, span.startOffset, span.endOffset) &&
					span.startOffset >= 0 && span.endOffset <= len(src.content) &&
					f.Evidence == workContent[span.startOffset:span.endOffset] {
					f.Evidence = src.content[span.startOffset:span.endOffset]
				}
				if src.resolved && (f.RuleID == "BB-SEC-001" || f.RuleID == "BB-CMD-001") {
					// Restore the imported spelling for evidence.
					original := strings.Join(src.original[startLine:endLine+1], "\n")
					if !strings.Contains(original, f.Evidence) {
						f.Evidence = original
					}
				}
				r.recordSource(src, startLine, endLine, f, src.action(span, f), f.Title)
			} else {
				if fenceLine > 0 {
					f.Location = location + ":" + strconv.Itoa(fenceLine)
				}
				r.recordFinding(f, normalizeActionText(f.Evidence))
			}
		}
		if !maskedAny {
			break
		}
		workContent = strings.Join(workLines, "\n")
	}
	r.inspectReads(ctx, src, comments, hasTestContext, ext)
}

func (r *ScanResult) recordFinding(f types.Finding, key string) int {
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
				return idx
			}
			tr.seenFiles[candFile] = struct{}{}
			tr.dupLocs = append(tr.dupLocs, candFile)
			r.suppressions.add("duplicate_static", f.RuleID)
			return idx
		}
		idx := len(r.Findings)
		r.Findings = append(r.Findings, f)
		r.dedupIndex[fk] = idx
		r.dupTrackers[idx] = &dupTracker{
			seenFiles: map[string]struct{}{candFile: {}},
		}
		return idx
	}
	r.Findings = append(r.Findings, f)
	return len(r.Findings) - 1
}

func (r *ScanResult) finalizeStaticScan() {
	for i := range r.Findings {
		stripInternalMetadata(&r.Findings[i])
		boundEvidence(&r.Findings[i])
	}
	r.dedupIndex = nil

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
	r.dupTrackers = nil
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
