package engine

import (
	"context"
	"fmt"
	"os"

	"github.com/kvx07/baitbox/internal/demo"
	"github.com/kvx07/baitbox/pkg/types"
)

// RunDemo exercises the real detonation and scan paths in display order.
func RunDemo(ctx context.Context) (reports []*types.Report, err error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("locate demo executable: %w", err)
	}
	dir, err := os.MkdirTemp("", "baitbox-demo-*")
	if err != nil {
		return nil, fmt.Errorf("prepare demo directory: %w", err)
	}
	defer cleanup(&err, "demo skills", func() error { return os.RemoveAll(dir) })

	for _, scenario := range demo.Scenarios() {
		if err := ctx.Err(); err != nil {
			return reports, err
		}
		var r *types.Report
		switch scenario.Kind {
		case types.TargetKindMCP:
			r, err = DetonateMCP(ctx, Options{Command: []string{exe, "__demo-mcp", scenario.ID}})
		case types.TargetKindSkill:
			var path string
			path, err = demo.MaterializeSkill(scenario.ID, dir)
			if err == nil {
				r, err = ScanTarget(ctx, path, Options{})
			}
		default:
			return reports, fmt.Errorf("invalid demo target kind %q", scenario.Kind)
		}
		if err != nil {
			return reports, fmt.Errorf("demo %s: %w", scenario.ID, err)
		}
		r.TargetName = scenario.ID
		reports = append(reports, r)
	}
	return reports, nil
}
