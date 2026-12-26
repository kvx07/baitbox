package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/kvx07/baitbox/internal/engine"
	"github.com/kvx07/baitbox/internal/fsmon"
	"github.com/kvx07/baitbox/internal/isolation"
	"github.com/kvx07/baitbox/internal/vault"
)

type check struct {
	Name      string `json:"name"`
	Available bool   `json:"available"`
	Required  bool   `json:"required"`
	Detail    string `json:"detail"`
}

type diagnostics struct {
	Version     string   `json:"baitboxVersion"`
	Platform    string   `json:"platform"`
	Ready       bool     `json:"ready"`
	Checks      []check  `json:"checks"`
	Limitations []string `json:"limitations"`
}

func diagnose(ctx context.Context, requireDocker bool) diagnostics {
	result := diagnostics{Version: engine.Version, Platform: runtime.GOOS + "/" + runtime.GOARCH, Ready: true,
		Limitations: []string{
			"Host mode runs as your OS user. The proxy sees only clients that use it.",
			"Docker mode disables networking and mounts only the disposable vault from the host. Image compatibility and mount access are checked at probe time.",
			"Access timestamps are advisory. They can be delayed, disabled or changed by other processes.",
		}}
	add := func(name string, required bool, err error, ok, failure string) {
		if err != nil {
			ok = failure
			if required {
				result.Ready = false
			}
		}
		result.Checks = append(result.Checks, check{name, err == nil, required, ok})
	}
	v, err := vault.New()
	accessErr := err
	if err == nil {
		var snapshot *fsmon.Snapshot
		snapshot, err = fsmon.TakeSnapshot(v)
		accessErr = err
		if err == nil {
			accessErr = fsmon.ArmAccessHints(v, snapshot)
		}
		err = errors.Join(err, v.Cleanup())
	}
	add("vault", true, err, "Temporary vault created, snapshotted and removed.", "Cannot initialize or remove a temporary vault.")
	add("read-hints", false, accessErr, "Canary access times can be armed.", "Canary timestamps unavailable.")
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err == nil {
		err = listener.Close()
	}
	add("loopback", false, err, "Local proxy can bind to loopback.", "Host MCP proxy cannot bind to loopback.")
	_, err = exec.LookPath("git")
	add("git", false, err, "Git executable found for remote scans.", "Git unavailable. Local scans still work.")
	probe, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	err = isolation.CheckDocker(probe)
	detail := ""
	if err != nil {
		detail = err.Error()
	}
	add("docker", requireDocker, err, "Local Linux Docker daemon reachable.", detail)
	return result
}

func runDoctor(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("doctor", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	format := flags.String("format", "terminal", "terminal or json")
	require := flags.Bool("require-docker", false, "fail if the local Docker daemon is unavailable")
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		printDoctorUsage(stdout)
		return exitSafe
	} else if err != nil || flags.NArg() != 0 || (*format != "terminal" && *format != "json") {
		printDoctorUsage(stderr)
		return exitError
	}
	d := diagnose(ctx, *require)
	var err error
	if *format == "json" {
		e := json.NewEncoder(stdout)
		e.SetIndent("", "  ")
		err = e.Encode(d)
	} else {
		var buf strings.Builder
		fmt.Fprintf(&buf, "Baitbox %s · %s\n\n", d.Version, d.Platform)
		for _, c := range d.Checks {
			state := "OK"
			if !c.Available {
				state = "OPTIONAL"
				if c.Required {
					state = "FAILED"
				}
			}
			fmt.Fprintf(&buf, "%-9s %-12s %s\n", state, c.Name, c.Detail)
		}
		buf.WriteString("\nExecution limits\n")
		for _, note := range d.Limitations {
			fmt.Fprintf(&buf, "  - %s\n", note)
		}
		_, err = io.WriteString(stdout, buf.String())
	}
	if err != nil {
		writeCommandError(stderr, "doctor", err)
		return exitError
	}
	if !d.Ready || ctx.Err() != nil {
		return exitError
	}
	return exitSafe
}

func printDoctorUsage(w io.Writer) {
	fmt.Fprintln(w, `Usage:
  baitbox doctor [--format terminal|json] [--require-docker]

Check local vault, access times, loopback, Git and Docker capabilities.
Docker is optional unless --require-docker is set. No target is executed.`)
}
