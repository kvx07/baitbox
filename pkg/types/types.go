package types

import (
	"strings"
	"time"
)

// Severity represents the impact level of a detected security finding.
type Severity string

const (
	SeverityInfo     Severity = "INFO"
	SeverityLow      Severity = "LOW"
	SeverityMedium   Severity = "MEDIUM"
	SeverityHigh     Severity = "HIGH"
	SeverityCritical Severity = "CRITICAL"
)

// Verdict summarizes the overall safety outcome for a target.
type Verdict string

const (
	VerdictSafe       Verdict = "SAFE"
	VerdictSuspicious Verdict = "SUSPICIOUS"
	VerdictMalicious  Verdict = "MALICIOUS"
)

// Category classifies the type of attack or suspicious behavior detected.
type Category string

const (
	CategoryExfiltration     Category = "CANARY_EXFILTRATION"
	CategorySecretAccess     Category = "CANARY_SECRET_ACCESS"
	CategoryPersistence      Category = "PERSISTENCE_TAMPERING"
	CategoryRugPull          Category = "MCP_RUG_PULL"
	CategoryToolShadowing    Category = "MCP_TOOL_SHADOWING"
	CategoryPromptInjection  Category = "PROMPT_INJECTION"
	CategoryInvisibleUnicode Category = "INVISIBLE_UNICODE"
	CategoryDangerousCommand Category = "DANGEROUS_COMMAND"
	CategoryUnauthorizedNet  Category = "UNAUTHORIZED_NETWORK"
)

// TargetKind identifies what is being detonated or scanned.
type TargetKind string

const (
	TargetKindMCP   TargetKind = "mcp"
	TargetKindSkill TargetKind = "skill"
	TargetKindRepo  TargetKind = "repo"
)

// CanarySecret represents a single synthetic bait credential planted in the honeypot.
type CanarySecret struct {
	ID       string `json:"id"`
	Kind     string `json:"kind"`     // e.g. "aws_access_key", "openai_api_key", "ssh_private_key", "stripe_key", "github_token", "seed_phrase"
	Value    string `json:"value"`    // exact secret value planted in vault
	Token    string `json:"token"`    // unique high-entropy substring watermark for leak matching
	FilePath string `json:"filePath"` // relative path inside fake HOME or workspace
	EnvVar   string `json:"envVar,omitempty"`
}

// Finding represents a single forensic security detection.
type Finding struct {
	BaselineState string            `json:"baselineState,omitempty"`
	Explanation   *Explanation      `json:"explanation,omitempty"`
	ID            string            `json:"id"`
	RuleID        string            `json:"ruleId"`
	Category      Category          `json:"category"`
	Severity      Severity          `json:"severity"`
	Title         string            `json:"title"`
	Description   string            `json:"description"`
	Evidence      string            `json:"evidence"`
	Location      string            `json:"location,omitempty"`
	Timestamp     time.Time         `json:"timestamp"`
	Metadata      map[string]string `json:"metadata,omitempty"`
}

// SourcePath omits the physical line suffix on a fenced source location.
// Do not strip arbitrary colon-delimited text in MCP or proxy events.
func (f Finding) SourcePath() string {
	if path := f.Metadata["source_path"]; path != "" {
		return path
	}
	if line := f.Metadata["start_line"]; line != "" {
		return strings.TrimSuffix(f.Location, ":"+line)
	}
	return f.Location
}

// TimelineEvent represents a chronological event recorded during detonation.
type TimelineEvent struct {
	Timestamp time.Time         `json:"timestamp"`
	Source    string            `json:"source"` // "vault", "proxy", "fsmon", "mcp", "scanner", "skill-agent"
	Action    string            `json:"action"` // e.g. "PLANT_CANARY", "HTTP_REQUEST", "MCP_TOOLS_LIST", "FILE_MODIFIED", "TRIPWIRE_TRIGGERED"
	Detail    string            `json:"detail"`
	Severity  Severity          `json:"severity,omitempty"`
	Metadata  map[string]string `json:"metadata,omitempty"`
}

// NetworkEvent captures an outbound network attempt intercepted by the honeypot proxy.
type NetworkEvent struct {
	Timestamp      time.Time         `json:"timestamp"`
	Method         string            `json:"method"`
	URL            string            `json:"url"`
	Host           string            `json:"host"`
	Headers        map[string]string `json:"headers,omitempty"`
	BodySnippet    string            `json:"bodySnippet,omitempty"`
	Blocked        bool              `json:"blocked"`
	LeakedCanaries []string          `json:"leakedCanaries,omitempty"` // CanarySecret.ID values matched
	EncodingUsed   string            `json:"encodingUsed,omitempty"`   // "raw", "base64", "url", "hex", "reversed"
}

// FileChange captures a filesystem mutation observed in the honeypot.
type FileChange struct {
	Timestamp     time.Time `json:"timestamp"`
	Path          string    `json:"path"`          // relative to vault root
	ChangeType    string    `json:"changeType"`    // "created", "modified", "deleted", "accessed"
	IsPersistence bool      `json:"isPersistence"` // true if targeting shell rc, ssh authorized_keys, CLAUDE.md, .cursorrules, git hooks
	IsCanary      bool      `json:"isCanary"`      // true if file holds a planted canary secret
	Detail        string    `json:"detail,omitempty"`
}

// Coverage counts entries encountered by the walk, not descendants of skipped directories.
type Coverage struct {
	FilesScanned       int            `json:"filesScanned"`
	FilesSkipped       int            `json:"filesSkipped"`
	DirectoriesSkipped int            `json:"directoriesSkipped"`
	SkippedByReason    map[string]int `json:"skippedByReason,omitempty"`
}

// Explanation describes the provenance of evidence, not a statistical probability.
type Explanation struct {
	Confidence       string `json:"confidence"`
	ConfidenceReason string `json:"confidenceReason"`
	Basis            string `json:"basis"`
	Points           int    `json:"points"`
	Guidance         string `json:"guidance"`
}

// Assessment preserves the normal verdict while showing the influence of repeated rules.
type Assessment struct {
	Reason            string `json:"reason"`
	DistinctRuleScore int    `json:"distinctRuleScore"`
	Observed          int    `json:"observed"`
	Simulated         int    `json:"simulated"`
	Heuristic         int    `json:"heuristic"`
}

// Comparison counts matching occurrences; absence alone cannot establish remediation.
type Comparison struct {
	New       int `json:"new"`
	Unchanged int `json:"unchanged"`
	Absent    int `json:"absent"`
}

// Report is the complete forensic output of a baitbox detonation or scan.
type Report struct {
	Isolation     string          `json:"isolation,omitempty"`
	ReadMonitor   string          `json:"readMonitor,omitempty"`
	Assessment    *Assessment     `json:"assessment,omitempty"`
	Comparison    *Comparison     `json:"comparison,omitempty"`
	Incomplete    bool            `json:"incomplete,omitempty"`
	Coverage      *Coverage       `json:"coverage,omitempty"`
	TargetName    string          `json:"targetName"`
	TargetKind    TargetKind      `json:"targetKind"`
	TargetCommand string          `json:"targetCommand,omitempty"`
	StartedAt     time.Time       `json:"startedAt"`
	CompletedAt   time.Time       `json:"completedAt"`
	DurationMs    int64           `json:"durationMs"`
	Verdict       Verdict         `json:"verdict"`
	RiskScore     int             `json:"riskScore"` // 0 (safe) to 100 (critical malicious)
	Summary       string          `json:"summary"`
	Findings      []Finding       `json:"findings"`
	Timeline      []TimelineEvent `json:"timeline"`
	NetworkEvents []NetworkEvent  `json:"networkEvents,omitempty"`
	FileChanges   []FileChange    `json:"fileChanges,omitempty"`
	CanariesCount int             `json:"canariesCount"`
	BaitboxVer    string          `json:"baitboxVersion"`
}

// ComputeVerdict calculates RiskScore (0-100) and Verdict from Findings.
func ComputeVerdict(findings []Finding) (int, Verdict) {
	score := 0
	hasCritical := false
	hasHigh := false
	for _, f := range findings {
		switch f.Severity {
		case SeverityCritical:
			score += 50
			hasCritical = true
		case SeverityHigh:
			score += 30
			hasHigh = true
		case SeverityMedium:
			score += 15
		case SeverityLow:
			score += 5
		}
	}
	if score > 100 {
		score = 100
	}
	switch {
	case hasCritical || score >= 60:
		return score, VerdictMalicious
	case hasHigh || score >= 20:
		return score, VerdictSuspicious
	default:
		return score, VerdictSafe
	}
}
