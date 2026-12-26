// Package report renders Baitbox forensic reports in human-readable terminal,
// JSON, offline HTML, and SARIF 2.1.0 formats.
package report

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/kvx07/baitbox/pkg/types"
)

// Format selects the output serialization for a forensic report.
type Format string

const (
	// FormatTerminal renders a rich ANSI terminal report.
	FormatTerminal Format = "terminal"
	// FormatJSON renders indented machine-readable JSON.
	FormatJSON Format = "json"
	// FormatSARIF renders a SARIF 2.1.0 log.
	FormatSARIF Format = "sarif"
	// FormatHTML renders a standalone, offline report.
	FormatHTML Format = "html"
)

// RenderOptions controls optional rendering behavior.
type RenderOptions struct {
	// NoColor disables ANSI color escape sequences in terminal output.
	NoColor bool
	// Verbose includes extra metadata such as headers, finding IDs, and
	// per-event metadata in terminal output.
	Verbose bool
}

// Render writes the report r to w in the requested format.
func Render(w io.Writer, r *types.Report, format Format, opts RenderOptions) error {
	if w == nil {
		return errors.New("baitbox: report writer is nil")
	}
	if r == nil {
		return errors.New("baitbox: report is nil")
	}
	switch Format(strings.ToLower(strings.TrimSpace(string(format)))) {
	case FormatTerminal:
		return renderTerminal(w, r, opts)
	case FormatJSON:
		return renderJSON(w, r)
	case FormatSARIF:
		return renderSARIF(w, r)
	case FormatHTML:
		return RenderHTML(w, []*types.Report{r}, opts)
	default:
		return fmt.Errorf("baitbox: unsupported report format %q", format)
	}
}

func writeString(w io.Writer, s string) error {
	_, err := io.WriteString(w, s)
	return err
}

func renderJSON(w io.Writer, r *types.Report) error {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return fmt.Errorf("baitbox: marshal report json: %w", err)
	}
	b = append(b, '\n')
	_, err = w.Write(b)
	if err != nil {
		return fmt.Errorf("baitbox: write report json: %w", err)
	}
	return nil
}
