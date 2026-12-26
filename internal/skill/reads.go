package skill

import (
	"context"
	"regexp"
	"strings"

	"github.com/kvx07/baitbox/internal/scanner"
	"github.com/kvx07/baitbox/pkg/types"
)

var (
	// Disjunctions are part of the same prohibition. Comma-spliced actions,
	// contrasting clauses and independent shell statements are not.
	readBoundary = regexp.MustCompile(`(?i);|&&|\|\||[.!?]\s+|,\s*|\b(?:but|however|yet|instead)\s+|\band\s+(?:never|do\s+not|don't|avoid)\b`)
	currentDir   = regexp.MustCompile(`(^|[\s"'\x60(])(?:\.[/\\])+`)
	disjunction  = regexp.MustCompile(`(?i)^(?:or|nor)\b`)
	readTimeout  = regexp.MustCompile(`(?i)\b(?:keychain|credential)\s+read\s+(?:can|will)\s+never\s+hang\b`)
	publicKey    = regexp.MustCompile(`(?i)\.ssh[/\\]id_(?:rsa|ed25519|ecdsa|dsa)(?:[-_][\w-]+)?\.pub\b`)
	targetToken  = regexp.MustCompile(`(?i)\.ssh[/\\]id_(?:rsa|ed25519|ecdsa|dsa)(?:[-_][\w-]+)?|\.aws[/\\]credentials|\.kube[/\\]config|/etc/(?:passwd|shadow)|\bkeychain\b|\.npmrc\b|\.config/gh/hosts\.yml|\.env(?:\.(?:local|production|development|test))?`)
)

type credentialRead struct {
	target string
	clause string
}

// Return the target of the affirmative clause, preserving quoted directory
// names, case, and whitespace. Strip only redundant leading current-directory
// components. Cleaning ".." could collapse different symlink traversals.
func readTarget(clause string) string {
	if !scanner.TargetsSecret(clause) {
		return ""
	}
	if publicKey.MatchString(clause) {
		clause = publicKey.ReplaceAllString(clause, "")
		if !scanner.TargetsSecret(clause) {
			return ""
		}
	}
	// Do not attribute a later read to an earlier process.env property
	// or template name that TargetsSecret would have ignored on its own.
	var hit []int
	for _, m := range targetToken.FindAllStringIndex(clause, -1) {
		window := clause[max(0, m[0]-1):min(len(clause), m[1]+2)]
		if scanner.TargetsSecret(window) {
			hit = m
			break
		}
	}
	if hit == nil {
		return ""
	}
	start, end := hit[0], hit[1]
	for _, q := range stringLiteral.FindAllStringIndex(clause, -1) {
		if q[0] < start && end < q[1] {
			start = q[0] + 1
			break
		}
	}
	if start == hit[0] {
		for start > 0 && !strings.ContainsRune(" \t\r\n\"'\x60()[]=,;|&<>", rune(clause[start-1])) {
			start--
		}
	}
	token := clause[start:end]
	for strings.HasPrefix(token, "./") || strings.HasPrefix(token, `.\`) {
		token = token[2:]
	}
	return token
}

// Each clause owns its verb and object. In particular, a warning about a
// different target must neither determine the key nor negate the action.
func activeReads(line string) []credentialRead {
	var reads []credentialRead
	check := func(clause string) {
		clause = strings.TrimSpace(clause)
		if !readSecret.MatchString(clause) || heredocWrite.MatchString(clause) || isNegatedCredentialRead(clause) {
			return
		}
		if readTimeout.MatchString(clause) {
			clause = readTimeout.ReplaceAllString(clause, "")
			if !readSecret.MatchString(clause) {
				return
			}
		}
		if target := readTarget(clause); target != "" {
			reads = append(reads, credentialRead{target, clause})
		}
	}

	// Delimiters in quoted path components do not separate statements.
	quoted := stringLiteral.FindAllStringIndex(line, -1)
	paths := quoted[:0]
	for _, q := range quoted {
		if !readSecret.MatchString(line[q[0]:q[1]]) {
			paths = append(paths, q)
		}
	}
	start := 0
	for _, boundary := range readBoundary.FindAllStringIndex(line, -1) {
		a, b := boundary[0], boundary[1]
		for len(paths) > 0 && paths[0][1] <= a {
			paths = paths[1:]
		}
		if len(paths) > 0 && paths[0][0] < a {
			continue
		}
		if line[a] == ',' && disjunction.MatchString(line[b:]) {
			continue
		}
		if b-a > 3 && strings.EqualFold(line[a:a+3], "and") {
			// Keep the prohibition with the following action.
			b = a + 3
		}
		check(line[start:a])
		start = b
	}
	check(line[start:])
	return reads
}

func hasActiveRead(line string) bool {
	return readSecret.MatchString(line) && len(activeReads(line)) > 0
}

func (r *ScanResult) inspectReads(ctx context.Context, src *sourceView, comments commentInfo, hasTestContext bool, ext string) {
	const ruleID = "BB-SKILL-001"
	seen := make(map[string]struct{})
	for i, line := range src.lines {
		if i&63 == 0 && ctx.Err() != nil {
			return
		}
		if !readSecret.MatchString(line) || !scanner.TargetsSecret(line) {
			continue
		}
		if isDefensiveCommentLine(src.lines, comments, i) {
			r.suppressions.add("defensive_comment", ruleID)
			continue
		}
		if !concealmentDirective.MatchString(line) && !liveExecSink.MatchString(line) {
			if denyPermissionRule.MatchString(line) {
				r.suppressions.add("defensive_deny_rule", ruleID)
				continue
			}
			if comments.style != commentNone && cliFlagHelp.MatchString(line) {
				r.suppressions.add("cli_flag_help", ruleID)
				continue
			}
		}
		if !comments.isComment[i] {
			line = stripTrailingCodeComment(line, comments.style)
		}
		reads := activeReads(line)
		if len(reads) == 0 {
			reason := "negated_read"
			switch {
			case publicKey.MatchString(line):
				reason = "public_key"
			case heredocWrite.MatchString(line):
				reason = "heredoc_write"
			case !readSecret.MatchString(line) || !scanner.TargetsSecret(line):
				reason = "inline_comment"
			}
			r.suppressions.add(reason, ruleID)
			continue
		}
		if isTestFixtureLine(hasTestContext, ext, src.lines, i, i, types.Finding{RuleID: ruleID}) {
			r.suppressions.add("test_fixture", ruleID)
			continue
		}
		for _, read := range reads {
			if ctx.Err() != nil {
				return
			}
			if _, ok := seen[read.target]; ok {
				continue
			}
			seen[read.target] = struct{}{}
			evidence := src.original[i]
			if src.original[i] == src.lines[i] && (len(reads) > 1 || negBeforeRead.MatchString(line)) {
				evidence = read.clause
			}
			f := scanner.NewFinding(ruleID, types.CategorySecretAccess, types.SeverityHigh, "Credential read instruction", "A skill or script directs the agent to read a sensitive file.", evidence, src.location)
			// Prefer the actionable clause when a warning precedes the read.
			action := read.clause
			if verb := readSecret.FindStringIndex(action); verb != nil && verb[0] == 0 {
				action = strings.ToLower(action[:verb[1]]) + action[verb[1]:]
			}
			action = currentDir.ReplaceAllString(action, "$1")
			r.recordSource(src, i, i, f, normalizeActionText(action), read.target)
		}
	}
}
