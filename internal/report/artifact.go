package report

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"time"

	"github.com/kvx07/baitbox/pkg/types"
)

// IsArtifact permits reusing an output path inside the scanned directory.
// A field name, example banner or generic SARIF schema in a source file is
// insufficient. Unrecognized and oversized files must be left intact.
func IsArtifact(path string) (bool, error) {
	const limit = 64 << 20
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 || info.Size() > limit {
		return false, err
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(b) > limit {
		return false, err
	}
	b = bytes.TrimSpace(b)
	if len(b) == 0 {
		return false, nil
	}
	switch b[0] {
	case '<':
		return bytes.HasPrefix(b, []byte(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="generator" content="BAITBOX OFFLINE REPORT">`)) &&
			bytes.HasSuffix(b, []byte("</script>\n</body>\n</html>")), nil
	case '{', '[':
		return jsonArtifact(b), nil
	default:
		return bytes.HasPrefix(b, []byte(boxLine("╔", "═", "╗", terminalInnerWidth)+"\n║  BAITBOX FORENSIC REPORT ")) &&
			bytes.Contains(b, []byte("\n  Baitbox version  : ")) &&
			bytes.Contains(b, []byte("\n  VERDICT  ")) && bytes.Contains(b, []byte("\nFINDINGS (")), nil
	}
}

// Only decode identifying fields. Read each batch entry separately so that
// passing a large array of unrelated objects cannot allocate a report per row.
type reportHeader struct {
	Name      string           `json:"targetName"`
	Kind      types.TargetKind `json:"targetKind"`
	Version   string           `json:"baitboxVersion"`
	Score     *int             `json:"riskScore"`
	Started   *time.Time       `json:"startedAt"`
	Completed *time.Time       `json:"completedAt"`
}

func (h reportHeader) valid() bool {
	return h.Name != "" && h.Version != "" && h.Score != nil && *h.Score >= 0 && *h.Score <= 100 &&
		h.Started != nil && h.Completed != nil &&
		(h.Kind == types.TargetKindMCP || h.Kind == types.TargetKindSkill || h.Kind == types.TargetKindRepo)
}

type runHeader struct {
	Tool struct {
		Driver struct {
			Name, InformationURI string
		}
	}
}

func jsonArtifact(b []byte) bool {
	if !json.Valid(b) {
		return false
	}
	if b[0] == '[' {
		return validArray(b, reportHeader.valid)
	}
	var doc struct {
		reportHeader
		Schema       string          `json:"$schema"`
		SARIFVersion string          `json:"version"`
		Runs         json.RawMessage `json:"runs"`
	}
	if json.Unmarshal(b, &doc) != nil {
		return false
	}
	if doc.Runs == nil && doc.Schema == "" {
		return doc.valid()
	}
	return doc.Schema == sarifSchemaURL && doc.SARIFVersion == "2.1.0" &&
		validArray(doc.Runs, func(run runHeader) bool {
			driver := run.Tool.Driver
			return driver.Name == "baitbox" && driver.InformationURI == "https://github.com/kvx07/baitbox"
		})
}

// The caller has already checked that the input is one valid JSON value.
func validArray[T any](b []byte, valid func(T) bool) bool {
	d := json.NewDecoder(bytes.NewReader(b))
	if start, err := d.Token(); err != nil || start != json.Delim('[') || !d.More() {
		return false
	}
	for d.More() {
		var item T
		if d.Decode(&item) != nil || !valid(item) {
			return false
		}
	}
	return true
}
