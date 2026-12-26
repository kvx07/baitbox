package main_test

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/kvx07/baitbox/pkg/types"
)

func TestDoctorAndFailClosedDocker(t *testing.T) {
	// Use an absent local socket so the suite never contacts a real daemon.
	t.Setenv("DOCKER_HOST", "unix://"+filepath.Join(t.TempDir(), "missing.sock"))
	for _, require := range []bool{false, true} {
		args := []string{"doctor", "--format=json"}
		exit := 0
		if require {
			args = append(args, "--require-docker")
			exit = 3
		}
		res := runCLI(t, args...)
		requireExit(t, res, exit, args...)
		var d struct {
			Ready  bool
			Checks []struct {
				Name                string
				Available, Required bool
			}
			Limitations []string
		}
		decodeSingleJSON(t, []byte(res.stdout), &d)
		if d.Ready == require || len(d.Limitations) < 2 {
			t.Fatal(res.stdout)
		}
		found := false
		for _, check := range d.Checks {
			if check.Name == "docker" && !check.Available && check.Required == require {
				found = true
			}
		}
		if !found {
			t.Error("missing daemon check")
		}
	}
	for _, flags := range [][]string{{"--isolate=docker"}, {"--isolate=docker", "--image=test"}, {"--isolate=docker", "--image=test", "--allow-host=localhost"}, {"--isolate=unknown"}, {"--image=test"}} {
		args := append([]string{"detonate", "--format=json"}, flags...)
		// If the implementation fell back to a host command, this trusted
		// built-in control would succeed. The requested isolation must fail.
		args = append(args, "--", baitboxBinary, "__demo-mcp", "clean-calculator-mcp")
		res := runCLI(t, args...)
		requireExit(t, res, 3, args...)
		var r types.Report
		decodeSingleJSON(t, []byte(res.stdout), &r)
		if !r.Incomplete || r.Verdict == types.VerdictSafe || len(r.Findings) > 0 {
			t.Error("failed probe returned a verdict")
		}
	}
	result := runCLI(t, "doctor")
	requireExit(t, result, 0, "doctor")
	if !strings.Contains(result.stdout, "Execution limits") || !strings.Contains(result.stdout, "OPTIONAL") {
		t.Fatal(result.stdout)
	}
	for _, args := range [][]string{{"doctor", "bad"}, {"doctor", "--format=html"}, {"doctor", "--no-such-flag"}} {
		requireExit(t, runCLI(t, args...), 3, args...)
	}
}

func TestDetonatePartialSARIF(t *testing.T) {
	res := runCLI(t, "detonate", "--format=sarif", "--", filepath.Join(t.TempDir(), "missing"))
	requireExit(t, res, 3, "detonate")
	var doc struct {
		Runs []struct {
			Invocations []struct{ ExecutionSuccessful *bool }
		}
	}
	decodeSingleJSON(t, []byte(res.stdout), &doc)
	if len(doc.Runs) != 1 || len(doc.Runs[0].Invocations) != 1 {
		t.Fatal("missing failed invocation")
	}
	ok := doc.Runs[0].Invocations[0].ExecutionSuccessful
	if ok == nil || *ok {
		t.Fatal("failed MCP invocation marked successful")
	}
}
