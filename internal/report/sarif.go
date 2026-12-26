package report

import (
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/kvx07/baitbox/pkg/types"
)

const sarifSchemaURL = "https://json.schemastore.org/sarif-2.1.0.json"

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool        sarifTool         `json:"tool"`
	Results     []sarifResult     `json:"results"`
	Invocations []sarifInvocation `json:"invocations,omitempty"`
	Properties  map[string]any    `json:"properties,omitempty"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version,omitempty"`
	InformationURI string      `json:"informationUri,omitempty"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID                   string                  `json:"id"`
	Name                 string                  `json:"name,omitempty"`
	ShortDescription     sarifMessage            `json:"shortDescription"`
	FullDescription      *sarifMessage           `json:"fullDescription,omitempty"`
	DefaultConfiguration *sarifRuleConfiguration `json:"defaultConfiguration,omitempty"`
	Properties           map[string]any          `json:"properties,omitempty"`
}

type sarifRuleConfiguration struct {
	Level string `json:"level"`
}

type sarifResult struct {
	BaselineState string          `json:"baselineState,omitempty"`
	RuleID        string          `json:"ruleId"`
	RuleIndex     int             `json:"ruleIndex"`
	Level         string          `json:"level"`
	Message       sarifMessage    `json:"message"`
	Locations     []sarifLocation `json:"locations,omitempty"`
	Properties    map[string]any  `json:"properties,omitempty"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation *sarifPhysicalLocation `json:"physicalLocation,omitempty"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
	EndLine   int `json:"endLine,omitempty"`
}

type sarifPhysicalLocation struct {
	Region           *sarifRegion          `json:"region,omitempty"`
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifInvocation struct {
	ExecutionSuccessful bool   `json:"executionSuccessful"`
	StartTimeUTC        string `json:"startTimeUtc,omitempty"`
	EndTimeUTC          string `json:"endTimeUtc,omitempty"`
}

// SARIF artifact locations must be URI references. Logical labels and
// tool names can also contain spaces, '#', '%' or non-ASCII characters.
// Preserve the original location in result.properties.location.
func physicalLocation(f types.Finding) *sarifPhysicalLocation {
	var loc sarifPhysicalLocation
	name := f.Location
	if start, err := strconv.Atoi(f.Metadata["start_line"]); err == nil && start > 0 {
		end, err := strconv.Atoi(f.Metadata["end_line"])
		if err != nil || end < start {
			end = start
		}
		loc.Region = &sarifRegion{StartLine: start, EndLine: end}
		name = filepath.ToSlash(f.SourcePath())
	} else if u, err := url.Parse(name); err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Hostname() != "" && u.User == nil && (u.RawQuery == "" || u.RawQuery == "redacted") {
		u.RawPath, u.RawFragment = "", ""
		loc.ArtifactLocation.URI = u.String()
		return &loc
	}
	u := url.URL{Path: name}
	uri := strings.ReplaceAll(u.EscapedPath(), ":", "%3A")
	if strings.HasPrefix(uri, "//") {
		uri = "%2F" + uri[1:]
	}
	loc.ArtifactLocation.URI = uri
	return &loc
}

func sarifLevel(sev types.Severity) string {
	switch sev {
	case types.SeverityCritical, types.SeverityHigh:
		return "error"
	case types.SeverityMedium:
		return "warning"
	case types.SeverityLow, types.SeverityInfo:
		return "note"
	default:
		return "note"
	}
}

func sarifLevelRank(level string) int {
	switch level {
	case "error":
		return 0
	case "warning":
		return 1
	default:
		return 2
	}
}

func renderSARIF(w io.Writer, r *types.Report) error {
	rules := make([]sarifRule, 0, len(r.Findings))
	ruleIndex := make(map[string]int, len(r.Findings))
	ruleLevel := make(map[string]string, len(r.Findings))
	results := make([]sarifResult, 0, len(r.Findings))

	for _, f := range r.Findings {
		ruleID := f.RuleID
		if ruleID == "" {
			if f.Category != "" {
				ruleID = string(f.Category)
			} else {
				ruleID = "BAITBOX_UNKNOWN_RULE"
			}
		}
		level := sarifLevel(f.Severity)

		idx, ok := ruleIndex[ruleID]
		if !ok {
			idx = len(rules)
			ruleIndex[ruleID] = idx
			ruleLevel[ruleID] = level
			short := f.Title
			if short == "" {
				short = ruleID
			}
			rule := sarifRule{
				ID:               ruleID,
				Name:             ruleID,
				ShortDescription: sarifMessage{Text: short},
				DefaultConfiguration: &sarifRuleConfiguration{
					Level: level,
				},
				Properties: map[string]any{
					"tags": []string{"security", "baitbox"},
				},
			}
			if f.Description != "" {
				rule.FullDescription = &sarifMessage{Text: f.Description}
			}
			if f.Category != "" {
				rule.Properties["category"] = string(f.Category)
			}
			rules = append(rules, rule)
		} else if sarifLevelRank(level) < sarifLevelRank(ruleLevel[ruleID]) {
			rules[idx].DefaultConfiguration.Level = level
			ruleLevel[ruleID] = level
		}

		msg := f.Title
		switch {
		case msg == "":
			msg = f.Description
		case f.Description != "":
			msg = f.Title + ": " + f.Description
		}
		if msg == "" {
			msg = ruleID
		}

		res := sarifResult{
			BaselineState: f.BaselineState,
			RuleID:        ruleID,
			RuleIndex:     idx,
			Level:         level,
			Message:       sarifMessage{Text: msg},
			Properties: map[string]any{
				"severity": string(f.Severity),
			},
		}
		if f.Explanation != nil {
			res.Properties["explanation"] = f.Explanation
		}
		if f.ID != "" {
			res.Properties["findingId"] = f.ID
		}
		if f.Category != "" {
			res.Properties["category"] = string(f.Category)
		}
		if f.Evidence != "" {
			res.Properties["evidence"] = f.Evidence
		}
		if f.Location != "" {
			res.Properties["location"] = f.Location
			res.Locations = []sarifLocation{{
				PhysicalLocation: physicalLocation(f),
			}}
		}
		if len(f.Metadata) > 0 {
			res.Properties["metadata"] = f.Metadata
		}
		results = append(results, res)
	}

	driver := sarifDriver{
		Name:           "baitbox",
		Version:        r.BaitboxVer,
		InformationURI: "https://github.com/kvx07/baitbox",
		Rules:          rules,
	}

	invocation := sarifInvocation{ExecutionSuccessful: !r.Incomplete}
	if !r.StartedAt.IsZero() {
		invocation.StartTimeUTC = r.StartedAt.UTC().Format(time.RFC3339Nano)
	}
	if !r.CompletedAt.IsZero() {
		invocation.EndTimeUTC = r.CompletedAt.UTC().Format(time.RFC3339Nano)
	}

	run := sarifRun{
		Tool:        sarifTool{Driver: driver},
		Results:     results,
		Invocations: []sarifInvocation{invocation},
		Properties: map[string]any{
			"targetName":    r.TargetName,
			"targetKind":    string(r.TargetKind),
			"verdict":       string(r.Verdict),
			"riskScore":     r.RiskScore,
			"durationMs":    r.DurationMs,
			"canariesCount": r.CanariesCount,
		},
	}

	if r.Isolation != "" {
		run.Properties["isolation"] = r.Isolation
	}
	if r.ReadMonitor != "" {
		run.Properties["readMonitor"] = r.ReadMonitor
	}
	if r.Comparison != nil {
		run.Properties["comparison"] = r.Comparison
	}
	if r.Assessment != nil {
		run.Properties["assessment"] = r.Assessment
	}
	if r.Coverage != nil {
		run.Properties["coverage"] = r.Coverage
	}
	if r.Incomplete {
		run.Properties["incomplete"] = true
		run.Properties["summary"] = r.Summary
	}
	log := sarifLog{
		Schema:  sarifSchemaURL,
		Version: "2.1.0",
		Runs:    []sarifRun{run},
	}

	b, err := json.MarshalIndent(log, "", "  ")
	if err != nil {
		return fmt.Errorf("baitbox: marshal sarif: %w", err)
	}
	b = append(b, '\n')
	if _, err := w.Write(b); err != nil {
		return fmt.Errorf("baitbox: write sarif: %w", err)
	}
	return nil
}
