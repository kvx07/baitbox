//go:build integration && (linux || darwin)

package main_test

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kvx07/baitbox/pkg/types"
)

// Requires a local Docker daemon and a bind-mountable TMPDIR. Import only
// binaries compiled from this checkout, no registry, base image or shell.
func TestDockerIsolation(t *testing.T) {
	check := runCLI(t, "doctor", "--require-docker")
	requireExit(t, check, 0, "doctor")
	socket := os.Getenv("DOCKER_HOST")
	if socket == "" {
		socket = "unix:///var/run/docker.sock"
	}
	if !strings.HasPrefix(socket, "unix:///") {
		t.Fatal("requires local Docker")
	}
	root, err := moduleRoot()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	name := "baitbox-selftest-" + strings.ToLower(rand.Text()) + ":local"
	docker := func(input *bytes.Buffer, args ...string) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "docker", args...)
		cmd.Env = []string{"HOME=" + dir, "DOCKER_CONFIG=" + dir, "DOCKER_HOST=" + socket, "PATH=/usr/bin:/bin"}
		cmd.Dir = dir
		if input != nil {
			cmd.Stdin = input
		}
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("Docker %s: %v", args[0], err)
		}
		return strings.TrimSpace(string(out))
	}
	arch := docker(nil, "version", "--format", "{{.Server.Arch}}")
	if arch != "amd64" && arch != "arm64" {
		t.Fatalf("unknown daemon architecture %q", arch)
	}
	var image bytes.Buffer
	tw := tar.NewWriter(&image)
	for _, src := range []struct{ binary, path string }{
		{"baitbox-bin", "./cmd/baitbox"}, {"check", "./internal/isolation/testdata/probe.go"},
	} {
		out := filepath.Join(dir, src.binary)
		build := exec.CommandContext(t.Context(), goCommand(), "build", "-trimpath", "-o", out, src.path)
		build.Dir = root
		build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+arch)
		if log, err := build.CombinedOutput(); err != nil {
			t.Fatalf("test image build: %v %s", err, log)
		}
		data, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		if err := tw.WriteHeader(&tar.Header{Name: src.binary, Size: int64(len(data)), Mode: 0755}); err != nil {
			t.Fatal(err)
		}
		if _, err = tw.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	docker(&image, "image", "import", "-", name)
	defer docker(nil, "image", "rm", name)
	for _, key := range []string{"OPENAI_API_KEY", "GITHUB_TOKEN", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "ANTHROPIC_API_KEY", "DOCKER_AUTH_CONFIG"} {
		t.Setenv(key, "host-sentinel")
	}
	for _, tc := range []struct {
		mode string
		exit int
	}{
		{"clean", 0}, {"write", 2}, {"bad", 3}, {"stall", 3},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			timeout := "15s"
			if tc.mode == "stall" {
				timeout = "2s"
			}
			res := runCLI(t, "detonate", "--format=json", "--isolate=docker", "--image", name, "--timeout", timeout, "--", "/check", tc.mode)
			requireExit(t, res, tc.exit, "detonate")
			var report types.Report
			if err := json.Unmarshal([]byte(res.stdout), &report); err != nil {
				t.Fatal(err)
			}
			if report.Isolation != "docker" || report.Incomplete != (tc.exit == 3) || len(report.NetworkEvents) != 0 || strings.Contains(res.stdout+res.stderr, "host-sentinel") {
				t.Error("unexpected Docker report")
			}
			if tc.mode == "write" && (len(report.Findings) != 1 || report.Findings[0].RuleID != "BB-FS-001") {
				t.Error("missed monitored write")
			}
			if tc.mode == "stall" && !strings.Contains(res.stderr, "deadline exceeded") {
				t.Error("missing deadline error")
			}
			if id := docker(nil, "ps", "--all", "--quiet", "--filter=ancestor="+name); id != "" {
				t.Error("container left behind")
			}
		})
	}
}
