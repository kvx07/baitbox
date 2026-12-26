//go:build unix

package mcp

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestTimeoutStopsChild(t *testing.T) {
	opts := helperOptions("child")
	opts.Timeout = 750 * time.Millisecond
	result, err := Detonate(context.Background(), opts)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(result.Stderr))
	if err != nil || pid <= 0 {
		t.Fatalf("missing child process ID: %q", result.Stderr)
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if syscall.Kill(pid, 0) == syscall.ESRCH {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("child process still exists after timeout")
}
