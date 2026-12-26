package isolation

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/kvx07/baitbox/internal/vault"
)

func TestLocalOnly(t *testing.T) {
	for _, host := range []string{"tcp://127.0.0.1:2375", "ssh://example.invalid", "unix://relative", "unix:///not/a/socket?query", "unix://" + t.TempDir()} {
		t.Setenv("DOCKER_HOST", host)
		if _, err := endpoint(); err == nil {
			t.Errorf("accepted %q", host)
		}
	}
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		return
	}
	t.Setenv("DOCKER_HOST", "")
	t.Setenv("DOCKER_CONTEXT", "nondefault")
	if _, err := endpoint(); err == nil {
		t.Fatal("ignored requested context")
	}
	dir, err := os.MkdirTemp("/tmp", "bb-test-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "dock.sock")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	t.Setenv("DOCKER_HOST", "unix://"+path)
	if actual, err := endpoint(); err != nil || actual != "unix://"+path {
		t.Fatalf("%s %v", actual, err)
	}
}

func TestImageMustBePinnedAndVolumeFree(t *testing.T) {
	id := "sha256:" + strings.Repeat("d", 64)
	doc := "[\"bad\"]"
	valid := fmt.Sprintf(`[{"Id":%q,"Os":"linux","Config":{}}]`, id)
	if got, err := resolveImage(valid); err != nil || got != id {
		t.Fatal(got, err)
	}
	for _, bad := range []string{doc, "{}", "null", "[]", strings.Replace(valid, "linux", "windows", 1), strings.Replace(valid, id, "image:latest", 1),
		strings.Replace(valid, "{}", `{"Volumes":{"/data":{}}}`, 1), strings.Replace(valid, "{}", "null", 1)} {
		if _, err := resolveImage(bad); err == nil {
			t.Error("accepted malformed image", bad)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, image := range []string{"", "--network=host", "not one", "x\ny"} {
		_, err := Prepare(ctx, &vault.Vault{}, image, []string{"/tool"})
		if err == nil || !strings.Contains(err.Error(), "--image") {
			t.Fatal("invalid image accepted")
		}
	}
}

func TestCreateArgsAndClientDoNotInheritCredentials(t *testing.T) {
	for _, key := range []string{"OPENAI_API_KEY", "AWS_ACCESS_KEY_ID", "GITHUB_TOKEN", "DOCKER_AUTH_CONFIG", "DOCKER_CONFIG", "HOME", "HTTP_PROXY"} {
		t.Setenv(key, "host-sentinel")
	}
	v, err := vault.New()
	if err != nil {
		t.Fatal(err)
	}
	defer v.Cleanup()
	client := &Container{dir: "/separate-config", host: "unix:///local.sock", exe: "/opt/bin/docker", id: strings.Repeat("d", 64)}
	image := "sha256:" + strings.Repeat("a", 64)
	args := createArgs(v, image, "unique", "501:20", []string{"/tool", "--privileged", "--network=host"})
	end := slices.Index(args, image)
	if end < 1 || args[end-1] != "--entrypoint=/tool" || !slices.Equal(args[end+1:], []string{"--privileged", "--network=host"}) {
		t.Error("command is not separated from Docker options")
		return
	}
	for _, arg := range []string{"--network=none", "--pull=never", "--read-only", "--no-healthcheck", "--cap-drop=ALL", "--security-opt=no-new-privileges=true",
		"--memory=256m", "--memory-swap=256m", "--cpus=1", "--pids-limit=96", "--user=501:20", "--env=HOME=/baitbox/home", "--workdir=/baitbox/workspace",
		"--mount=type=bind,src=" + v.RootDir + ",dst=/baitbox,bind-recursive=disabled"} {
		if !slices.Contains(args[:end], arg) {
			t.Errorf("missing Docker option %s", arg)
		}
	}
	for _, part := range [][]string{args[:end], client.Env(), client.Command()} {
		text := strings.Join(part, " ")
		for _, bad := range []string{"host-sentinel", "--privileged", "--network=host", "DOCKER_AUTH_CONFIG", "--env-file", "--use-api-socket", "--publish"} {
			if strings.Contains(text, bad) {
				t.Errorf("disallowed value %s", bad)
			}
		}
	}
	if strings.Count(strings.Join(args, " "), "--mount=") != 1 || !slices.Contains(client.Env(), "DOCKER_CONFIG=/separate-config") || !slices.Contains(client.Env(), "HOME=/separate-config") || client.WorkDir() != client.dir {
		t.Error("missing isolation")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := Prepare(ctx, v, "mock", []string{"/tool"}); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	var out outputBuffer
	if _, err := out.Write(make([]byte, 4<<20+1)); err == nil {
		t.Error("unbounded output")
	}
}
