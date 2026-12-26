// Package isolation prepares a local Docker container for a single stdio MCP
// probe. Docker is optional. It is never a fallback for another execution mode.
package isolation

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/kvx07/baitbox/internal/procgroup"
	"github.com/kvx07/baitbox/internal/vault"
)

var idPattern = regexp.MustCompile("^[0-9a-f]{64}$")

const claimLabel = "org.baitbox.probe="

// Container owns only its random, private client directory and its own
// container. The vault is always cleaned up separately by the engine.
type Container struct {
	ImageID        string
	exe, host, dir string
	name, id       string
}

func endpoint() (string, error) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		return "", errors.New("Docker isolation requires Linux or macOS")
	}
	host := os.Getenv("DOCKER_HOST")
	if host == "" {
		if cfg := os.Getenv("DOCKER_CONTEXT"); cfg != "" && cfg != "default" {
			return "", errors.New("set DOCKER_HOST to the local Unix socket for this Docker context")
		}
		host = "unix:///var/run/docker.sock"
	}
	path, ok := strings.CutPrefix(host, "unix://")
	if !ok || !filepath.IsAbs(path) || strings.ContainsAny(path, "?#\r\n\x00") {
		return "", errors.New("Docker requires a local unix:/// socket in DOCKER_HOST")
	}
	st, err := os.Stat(path)
	if err != nil || st.Mode()&os.ModeSocket == 0 {
		return "", errors.New("Docker socket unavailable, start your local daemon or set DOCKER_HOST to its Unix socket")
	}
	return host, nil
}

func newClient() (*Container, error) {
	host, err := endpoint()
	if err != nil {
		return nil, err
	}
	exe, err := exec.LookPath("docker")
	if err != nil {
		return nil, errors.New("Docker CLI unavailable")
	}
	dir, err := os.MkdirTemp("", "baitbox-docker-")
	if err != nil {
		return nil, err
	}
	return &Container{exe: exe, host: host, dir: dir}, nil
}

// The client is a trusted local executable. Never load the user's Docker
// config, credential helpers, contexts, proxy settings or shell environment.
func (c *Container) Env() []string {
	return []string{"PATH=/usr/bin:/bin", "HOME=" + c.dir, "DOCKER_CONFIG=" + c.dir, "TMPDIR=" + c.dir, "DOCKER_HOST=" + c.host}
}
func (c *Container) WorkDir() string { return c.dir }
func (c *Container) Command() []string {
	return []string{c.exe, "start", "--attach", "--interactive", c.id}
}

type outputBuffer struct{ buf bytes.Buffer }

func (b *outputBuffer) Write(p []byte) (int, error) {
	if len(p) > (4<<20)-b.buf.Len() {
		return 0, errors.New("oversized Docker response")
	}
	return b.buf.Write(p)
}

func (c *Container) run(ctx context.Context, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, c.exe, args...)
	procgroup.Prepare(cmd)
	cmd.Dir, cmd.Env, cmd.WaitDelay = c.dir, c.Env(), 300*time.Millisecond
	var out outputBuffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		// Docker errors and image metadata are untrusted. Do not reflect
		// them (or their environment) into a user's terminal.
		return "", fmt.Errorf("Docker %s: %w", args[0], err)
	}
	return strings.TrimSpace(out.buf.String()), nil
}

// CheckDocker only queries the daemon. It never loads or starts an image.
func CheckDocker(ctx context.Context) (err error) {
	c, err := newClient()
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, c.Close()) }()
	osType, err := c.run(ctx, "version", "--format", "{{.Server.Os}}")
	if err != nil {
		return fmt.Errorf("local Docker daemon unavailable: %w", err)
	}
	if osType != "linux" {
		return errors.New("Docker daemon must run Linux containers")
	}
	return nil
}

func resolveImage(doc string) (string, error) {
	var images []struct {
		ID, OS string
		Config *struct{ Volumes map[string]json.RawMessage }
	}
	if json.Unmarshal([]byte(doc), &images) != nil || len(images) != 1 || images[0].Config == nil || images[0].OS != "linux" {
		return "", errors.New("expected a local Linux image")
	}
	i := images[0]
	if !strings.HasPrefix(i.ID, "sha256:") || !idPattern.MatchString(strings.TrimPrefix(i.ID, "sha256:")) {
		return "", errors.New("invalid Docker image ID")
	}
	if len(i.Config.Volumes) != 0 {
		return "", errors.New("Docker image declares extra writable volumes")
	}
	// Pin the inspected image, even if the tag changes before creation.
	return i.ID, nil
}

func userIDs(v *vault.Vault) (string, error) {
	uid, gid := os.Getuid(), os.Getgid()
	if uid < 0 || gid < 0 {
		return "", errors.New("local UID and GID are required")
	}
	if gid == 0 {
		gid = 65534
	}
	if uid == 0 {
		// A privileged launcher must still run the target as a non-root
		// account. Only touch the new vault before any child has started.
		uid, gid = 65534, 65534
		err := filepath.WalkDir(v.RootDir, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !d.IsDir() && !d.Type().IsRegular() {
				return errors.New("unexpected file in new vault")
			}
			return os.Lchown(p, uid, gid)
		})
		if err != nil {
			return "", fmt.Errorf("set vault owner: %w", err)
		}
	}
	return fmt.Sprintf("%d:%d", uid, gid), nil
}

func createArgs(v *vault.Vault, imageID, name, user string, command []string) []string {
	args := []string{"create", "--name=" + name, "--label=" + claimLabel + name, "--pull=never",
		"--interactive", "--network=none", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges=true",
		"--user=" + user, "--pids-limit=96", "--memory=256m", "--memory-swap=256m", "--cpus=1",
		"--ulimit=nofile=512:512", "--no-healthcheck", "--log-driver=none",
		"--tmpfs=/tmp:rw,nosuid,nodev,noexec,size=64m,mode=1777",
		"--mount=type=bind,src=" + v.RootDir + ",dst=/baitbox,bind-recursive=disabled",
		"--workdir=/baitbox/workspace", "--env=HOME=/baitbox/home", "--env=USERPROFILE=/baitbox/home",
		"--env=XDG_CONFIG_HOME=/baitbox/home/.config", "--env=TMPDIR=/baitbox/tmp",
	}
	for _, c := range v.Canaries {
		switch c.EnvVar {
		case "OPENAI_API_KEY", "AWS_ACCESS_KEY_ID", "GITHUB_TOKEN":
			args = append(args, "--env="+c.EnvVar+"="+c.Value)
		}
	}
	args = append(args, "--entrypoint="+command[0], imageID)
	return append(args, command[1:]...)
}

// Prepare creates, but does not start, a container. This split lets us
// identify the exact instance to remove even if the attach client is killed.
func Prepare(ctx context.Context, v *vault.Vault, image string, command []string) (_ *Container, err error) {
	if image == "" || strings.HasPrefix(image, "-") || strings.ContainsAny(image, " \r\n\t") {
		return nil, errors.New("Docker isolation requires --image with a local image name or ID")
	}
	if len(command) == 0 || strings.TrimSpace(command[0]) == "" {
		return nil, errors.New("missing container executable")
	}
	if !filepath.IsAbs(v.RootDir) || strings.ContainsAny(v.RootDir, ",\"\r\n") {
		return nil, errors.New("invalid temporary directory for Docker bind mount")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c, err := newClient()
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, c.Close())
		}
	}()
	doc, err := c.run(ctx, "image", "inspect", "--", image)
	if err != nil {
		return nil, fmt.Errorf("inspect local image (no pulls permitted): %w", err)
	}
	imageID, err := resolveImage(doc)
	if err != nil {
		return nil, err
	}
	user, err := userIDs(v)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c.name = "baitbox-" + strings.ToLower(rand.Text())
	// Once creation begins, collect the ID even if the user cancels. No
	// target runs here. A separate short deadline bounds daemon trouble.
	setup, stop := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer stop()
	id, err := c.run(setup, createArgs(v, imageID, c.name, user, command)...)
	if err != nil {
		return nil, fmt.Errorf("create isolated container (ensure Docker can mount the temporary directory): %w", err)
	}
	if !idPattern.MatchString(id) {
		return nil, errors.New("invalid Docker container ID")
	}
	c.id = id
	c.ImageID = imageID
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *Container) Close() (err error) {
	defer func() { err = errors.Join(err, os.RemoveAll(c.dir)) }()
	if c.name == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	id := c.id
	if id == "" {
		// If creation failed after reaching the daemon, remove only the
		// exact unique name with our matching ownership label.
		id, err = c.run(ctx, "ps", "--all", "--no-trunc", "--filter=name=^/"+c.name+"$", "--filter=label="+claimLabel+c.name, "--format={{.ID}}")
		if err != nil || id != "" && !idPattern.MatchString(id) {
			return fmt.Errorf("could not verify cleanup of Docker container %s", c.name)
		}
	}
	if id != "" {
		if _, err = c.run(ctx, "rm", "--force", "--volumes", id); err != nil {
			return fmt.Errorf("remove Docker container %s: %w", c.name, err)
		}
	}
	c.name, c.id = "", ""
	return nil
}
