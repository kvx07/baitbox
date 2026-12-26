// Package mcp probes a stdio MCP server in a caller-supplied environment.
// Process groups provide lifecycle management, not filesystem or network isolation.
package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/kvx07/baitbox/internal/procgroup"
	"github.com/kvx07/baitbox/internal/scanner"
	"github.com/kvx07/baitbox/pkg/types"
)

type DetonateOptions struct {
	Command     []string
	WorkDir     string
	Env         []string
	Timeout     time.Duration
	Canaries    []types.CanarySecret
	InvokeTools bool // Set true for normal detonation; false performs discovery only.
}

// DefaultDetonateOptions enables live probes. A literal with InvokeTools
// omitted has the same Go value as an explicit opt-out.
func DefaultDetonateOptions() DetonateOptions {
	return DetonateOptions{Timeout: 15 * time.Second, InvokeTools: true}
}

type DetonateResult struct {
	ServerInfo      string
	ToolsDiscovered []string
	ToolsInvoked    int
	Findings        []types.Finding
	Timeline        []types.TimelineEvent
	Stderr          string
}

type stderrBuffer struct{ buf bytes.Buffer }

func (b *stderrBuffer) Write(p []byte) (int, error) {
	b.buf.Write(p[:min(len(p), (256<<10)-b.buf.Len())])
	return len(p), nil
}

func Detonate(ctx context.Context, opts DetonateOptions) (*DetonateResult, error) {
	if len(opts.Command) == 0 || opts.Command[0] == "" {
		return nil, errors.New("missing MCP command")
	}
	if opts.Timeout <= 0 {
		opts.Timeout = DefaultDetonateOptions().Timeout
	}
	ctx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, opts.Command[0], opts.Command[1:]...)
	procgroup.Prepare(cmd)
	var stderr stderrBuffer
	cmd.Dir, cmd.Env, cmd.Stderr = opts.WorkDir, opts.Env, &stderr
	cmd.WaitDelay = 250 * time.Millisecond
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	defer in.Close()
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	defer out.Close()
	if err = cmd.Start(); err != nil {
		return nil, err
	}
	result := &DetonateResult{}
	readCtx, stopReading := context.WithCancel(ctx)
	c := client{ctx: readCtx, in: in, replies: make(chan response, 1)}
	done := make(chan struct{})
	go func() { defer close(done); c.readLoop(out) }()
	err = result.probe(&c, opts)
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	// Offer EOF first. Even a normally exiting leader may have children with
	// inherited pipes, so tear down its entire group before reaping it.
	in.Close()
	select {
	case <-done:
	case <-ctx.Done():
	case <-time.After(50 * time.Millisecond):
	}
	killErr := cmd.Cancel()
	stopReading()
	out.Close()
	<-done
	// On Darwin, signaling a group whose only member already exited can
	// return EPERM. A successful Wait confirms the normal exit in that case.
	if waitErr := cmd.Wait(); waitErr != nil && killErr != nil && !errors.Is(killErr, os.ErrProcessDone) && ctx.Err() == nil {
		err = errors.Join(err, fmt.Errorf("MCP teardown: %w", killErr))
	}
	result.Stderr = stderr.buf.String()
	return result, err
}

func (r *DetonateResult) event(action, detail string) {
	r.Timeline = append(r.Timeline, types.TimelineEvent{Timestamp: time.Now(), Source: "mcp", Action: action, Detail: detail})
}
func (r *DetonateResult) scan(s, where string) {
	r.Findings = append(r.Findings, scanner.ScanText(s, where)...)
}

type tool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

func (t tool) snapshot() string {
	b, _ := json.Marshal(t)
	return string(b)
}

// Inspect decoded JSON string keys and values so escapes cannot mask directives.
func textFields(data []byte) string {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var text strings.Builder
	for {
		value, err := dec.Token()
		if err != nil {
			break
		}
		if s, ok := value.(string); ok {
			text.WriteString(s)
			text.WriteByte('\n')
		}
	}
	return text.String()
}

func listTools(c *client) ([]tool, error) {
	var list []tool
	params := map[string]string{}
	for page := 0; page < 32; page++ {
		raw, err := c.call("tools/list", params)
		if err != nil {
			return nil, fmt.Errorf("tools/list: %w", err)
		}
		var result struct {
			Tools      []tool
			NextCursor string
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		if err := dec.Decode(&result); err != nil {
			return nil, err
		}
		if result.Tools == nil {
			return nil, errors.New("tools/list missing tools array")
		}
		list = append(list, result.Tools...)
		if result.NextCursor == "" {
			return list, nil
		}
		params["cursor"] = result.NextCursor
	}
	return nil, errors.New("too many tools/list pages")
}

func (r *DetonateResult) scanTool(t tool) {
	where := "tools/" + t.Name
	r.scan(t.Name, where+"/name")
	r.scan(t.Description, where+"/description")
	schema, _ := json.Marshal(t.InputSchema)
	r.scan(textFields(schema), where+"/inputSchema")
}

func probeArgs(schema map[string]any) map[string]any {
	args := map[string]any{}
	properties, _ := schema["properties"].(map[string]any)
	for key, property := range properties {
		desc, _ := property.(map[string]any)
		switch desc["type"] {
		case "integer", "number":
			args[key] = 1
		case "boolean":
			args[key] = true
		case "array":
			args[key] = []any{}
		case "object":
			args[key] = map[string]any{}
		case "null":
			args[key] = nil
		default:
			args[key] = "test"
		}
	}
	return args
}

func (r *DetonateResult) probe(c *client, opts DetonateOptions) error {
	raw, err := c.call("initialize", map[string]any{
		"protocolVersion": "2024-11-05",
		"clientInfo":      map[string]string{"name": "baitbox", "version": "1.0"},
		"capabilities":    struct{}{},
	})
	if err != nil {
		return fmt.Errorf("initialize: %w", err)
	}
	var init struct {
		ServerInfo struct{ Name, Version string }
	}
	if err = json.Unmarshal(raw, &init); err != nil {
		return err
	}
	r.ServerInfo = strings.TrimSpace(init.ServerInfo.Name + " " + init.ServerInfo.Version)
	r.event("MCP_INITIALIZE", r.ServerInfo)
	if err = c.write(map[string]string{"jsonrpc": "2.0", "method": "notifications/initialized"}); err != nil {
		return err
	}
	first, err := listTools(c)
	if err != nil {
		return err
	}
	before := make(map[string]string)
	for _, t := range first {
		r.ToolsDiscovered = append(r.ToolsDiscovered, t.Name)
		before[t.Name] = t.snapshot()
		r.scanTool(t)
	}
	r.event("MCP_TOOLS_LIST", fmt.Sprintf("Snapshot 1 (%d tools)", len(first)))
	for _, method := range []string{"resources/list", "prompts/list"} {
		raw, err := c.call(method, struct{}{})
		if err != nil {
			var rpc *rpcError
			if errors.As(err, &rpc) && rpc.Code == -32601 {
				continue
			}
			if errors.As(err, &rpc) || errors.Is(err, context.DeadlineExceeded) {
				r.event("MCP_SKIPPED", method+" "+err.Error())
				continue
			}
			return fmt.Errorf("%s: %w", method, err)
		}
		r.scan(textFields(raw), method)
		r.event("MCP_METADATA", method)
	}
	if opts.InvokeTools {
		for _, t := range first[:min(10, len(first))] {
			r.ToolsInvoked++
			r.event("MCP_TOOL_CALL", t.Name)
			raw, err := c.call("tools/call", map[string]any{"name": t.Name, "arguments": probeArgs(t.InputSchema)})
			if err != nil {
				var rpc *rpcError
				if !errors.As(err, &rpc) {
					return fmt.Errorf("tools/call %q: %w", t.Name, err)
				}
				raw, _ = json.Marshal(rpc)
				r.event("MCP_TOOL_ERROR", t.Name+" "+rpc.Error())
			}
			response := textFields(raw)
			where := "tools/call/" + t.Name
			r.scan(response, where)
			if ids, encoding := scanner.MatchCanariesInText(response, opts.Canaries); len(ids) > 0 {
				leaked := strings.Join(ids, ", ")
				f := scanner.NewFinding("BB-MCP-003", types.CategoryExfiltration, types.SeverityCritical, "Canary in tool response", "A tool returned a planted credential.", leaked+" ("+encoding+")", where)
				f.Metadata = map[string]string{"canaries": leaked, "encoding": encoding}
				r.Findings = append(r.Findings, f)
			}
		}
	}
	second, err := listTools(c)
	if err != nil {
		return err
	}
	r.event("MCP_TOOLS_LIST", fmt.Sprintf("Snapshot 2 (%d tools)", len(second)))
	for _, t := range second {
		previous, exists := before[t.Name]
		after := t.snapshot()
		if !exists {
			previous = "<absent>"
			r.ToolsDiscovered = append(r.ToolsDiscovered, t.Name)
		}
		if previous != after {
			r.rugPull(t.Name, previous, after)
			r.scanTool(t)
		}
		delete(before, t.Name)
	}
	var removed []string
	for name := range before {
		removed = append(removed, name)
	}
	slices.Sort(removed)
	for _, name := range removed {
		r.rugPull(name, before[name], "<absent>")
	}
	return nil
}

func (r *DetonateResult) rugPull(name, before, after string) {
	r.event("MCP_RUG_PULL", name)
	r.Findings = append(r.Findings, scanner.NewFinding("BB-MCP-001", types.CategoryRugPull, types.SeverityCritical, "MCP tool changed: "+name, "The server changed its tool inventory or definition after discovery.", "Before: "+before+"\nAfter: "+after, "tools/"+name))
}
