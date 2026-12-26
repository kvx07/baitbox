package skill

import (
	"context"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/kvx07/baitbox/internal/scanner"
	"github.com/kvx07/baitbox/pkg/types"
)

// Scanner offsets refer to the current input. Keep line starts stable across
// filtering passes and map joined fence lines back to their original rows.
type sourceView struct {
	location        string
	content         string
	lines, original []string
	starts          []int
	fenceLine       int
	physicalEnds    []int
}

func newSource(ctx context.Context, content, location, ext string, fenceLine int) *sourceView {
	src := &sourceView{location: location, fenceLine: fenceLine}
	if fenceLine != 0 && continuation.MatchString(content) {
		row := fenceLine
		for line := range strings.SplitSeq(content, "\n") {
			if row&255 == 0 && ctx.Err() != nil {
				return nil
			}
			if !strings.HasSuffix(strings.TrimSuffix(line, "\r"), `\`) {
				src.physicalEnds = append(src.physicalEnds, row)
			}
			row++
		}
		if len(src.physicalEnds) == 0 || src.physicalEnds[len(src.physicalEnds)-1] != row-1 {
			src.physicalEnds = append(src.physicalEnds, row-1)
		}
		content = continuation.ReplaceAllString(content, "")
	}
	src.original = strings.Split(content, "\n")
	src.content = resolveImports(content, ext)
	src.lines = src.original
	if src.content != content {
		src.lines = strings.Split(src.content, "\n")
	}
	src.starts = make([]int, len(src.lines))
	pos := 0
	for i, line := range src.lines {
		if i&255 == 0 && ctx.Err() != nil {
			return nil
		}
		src.starts[i] = pos
		pos += len(line) + 1
	}
	return src
}

func (s *sourceView) lineAt(offset int) int {
	return sort.SearchInts(s.starts, offset+1) - 1
}

func (s *sourceView) physical(first, last int) (int, int) {
	if len(s.physicalEnds) == 0 {
		base := max(1, s.fenceLine)
		return base + first, base + last
	}
	start := s.fenceLine
	if first > 0 {
		start = s.physicalEnds[first-1] + 1
	}
	return start, s.physicalEnds[last]
}

// Older scanner implementations return only the matched string. Check its
// bounded surrounding context, including wrapped defensive quotes, without
// ever scanning the entire prefix or rechecking identical contexts.
func fallbackInstruction(ctx context.Context, content, location string, f types.Finding, pos int) int {
	needle := f.Evidence
	seen := make(map[string]bool)
	for pos >= 0 {
		if ctx.Err() != nil {
			return -1
		}
		end := pos + len(needle)
		before := content[max(0, pos-160):pos]
		after := content[end:min(len(content), end+96)]
		// Neighbouring occurrences cannot stand in for this one.
		sample := strings.ReplaceAll(before, needle, " ") + needle + strings.ReplaceAll(after, needle, " ")
		if !seen[sample] {
			if len(seen) >= 32 {
				return -1
			}
			seen[sample] = true
			for _, hit := range scanner.ScanStaticText(sample, location) {
				if hit.RuleID == f.RuleID && hit.Evidence == needle {
					return pos
				}
			}
		}
		next := strings.Index(content[end:], needle)
		if next < 0 {
			break
		}
		pos = end + next
	}
	return -1
}

type sourceSpan struct {
	first, last int
	endColumn   int // exclusive byte position on the last line
}

func (s *sourceView) span(ctx context.Context, content string, f *types.Finding) (sourceSpan, bool) {
	raw := f.Metadata["static_offset"]
	delete(f.Metadata, "static_offset")
	needle := f.Evidence
	if f.RuleID == "BB-UNI-002" {
		if text, err := strconv.Unquote(needle); err == nil {
			needle = text
		}
	}
	if needle == "" || f.RuleID == "BB-UNI-001" {
		return sourceSpan{}, false
	}
	off, err := strconv.Atoi(raw)
	if err != nil || off < 0 || off > len(content)-len(needle) || !strings.HasPrefix(content[off:], needle) {
		off = strings.Index(content, needle)
		if off < 0 {
			return sourceSpan{}, false
		}
		if (f.RuleID == "BB-PI-001" || f.RuleID == "BB-MCP-002") && strings.Contains(content[off+len(needle):], needle) {
			off = fallbackInstruction(ctx, content, s.location, *f, off)
			if off < 0 {
				return sourceSpan{}, false
			}
		}
	}
	end := off + len(needle)
	last := s.lineAt(end - 1)
	return sourceSpan{first: s.lineAt(off), last: last, endColumn: end - s.starts[last]}, true
}

func (s *sourceView) action(span sourceSpan, f types.Finding) string {
	first, last := span.first, span.last
	text := normalizeActionText(strings.Join(s.original[first:last+1], "\n"))
	if first == last && (f.RuleID == "BB-PI-001" || f.RuleID == "BB-MCP-002") {
		// A polite prefix does not make the line a complete action. Look
		// after the match and stop at the enclosing Markdown boundary.
		if strings.Trim(s.lines[last][span.endColumn:], " \t\r.!?:;\"'\x60*") == "" {
			for _, line := range s.original[last+1:] {
				next := strings.TrimSpace(line)
				if next == "" {
					continue
				}
				if !strings.HasPrefix(next, "\x60\x60\x60") && !strings.HasPrefix(next, "~~~") {
					text += "\n" + normalizeActionText(next)
				}
				break
			}
		}
	}
	return text
}

type physicalHit struct {
	rule     string
	category types.Category
	line     int
	target   string
}

func metadata(f *types.Finding) map[string]string {
	if f.Metadata == nil {
		f.Metadata = make(map[string]string)
	}
	return f.Metadata
}

// An action may be found in the whole file and again in its fence, even
// when joining a continuation changes the text used for cross-file grouping.
func (r *ScanResult) recordSource(src *sourceView, first, last int, f types.Finding, key, target string) {
	start, end := src.physical(first, last)
	id := physicalHit{f.RuleID, f.Category, start, target}
	if idx, ok := r.fileHits[id]; ok {
		// A joined continuation can extend a match first seen in the raw
		// file. Keep the primary file's own span when duplicates follow.
		prev := &r.Findings[idx]
		if prev.Location == src.location && prev.Metadata["start_line"] == strconv.Itoa(start) {
			if oldEnd, _ := strconv.Atoi(prev.Metadata["end_line"]); end > oldEnd {
				prev.Metadata["end_line"] = strconv.Itoa(end)
				prev.Evidence = f.Evidence
			}
		}
		return
	}
	if src.fenceLine > 0 {
		f.Location = src.location + ":" + strconv.Itoa(start)
	}
	metadata(&f)["start_line"] = strconv.Itoa(start)
	f.Metadata["end_line"] = strconv.Itoa(end)
	idx := r.recordFinding(f, key)
	if r.fileHits != nil {
		r.fileHits[id] = idx
	}
}

const maxEvidenceBytes = 1024

// Keep complete text through filtering and deduplication. Only the exported
// excerpt is shortened, so identical prefixes never merge distinct actions.
func boundEvidence(f *types.Finding) {
	if len(f.Evidence) <= maxEvidenceBytes {
		return
	}
	const marker = " … "
	evidence := f.Evidence
	n := (maxEvidenceBytes - len(marker)) / 2
	left, right := n, len(evidence)-n
	for left > 0 && !utf8.RuneStart(evidence[left]) {
		left--
	}
	for right < len(evidence) && !utf8.RuneStart(evidence[right]) {
		right++
	}
	f.Evidence = evidence[:left] + marker + evidence[right:]
	metadata(f)["evidence_truncated"] = "true"
	f.Metadata["evidence_original_bytes"] = strconv.Itoa(len(evidence))
}
