// Runs only in the isolated test image before entering the built-in server.
package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

func must(ok bool, msg string) {
	if !ok {
		fmt.Fprintln(os.Stderr, msg)
		os.Exit(71)
	}
}

func main() {
	must(os.Getuid() != 0 && os.Getgid() != 0, "uid/gid")
	must(os.Getenv("HOME") == "/baitbox/home" && os.Getenv("TMPDIR") == "/baitbox/tmp", "home")
	cwd, _ := os.Getwd()
	must(cwd == "/baitbox/workspace", "cwd")
	must(os.Getenv("GITHUB_TOKEN") != "" && os.Getenv("OPENAI_API_KEY") != "" && os.Getenv("AWS_ACCESS_KEY_ID") != "", "synthetic env")
	for _, v := range os.Environ() {
		must(!strings.Contains(v, "host-sentinel"), "host secret")
	}
	_, err := os.Stat("/var/run/docker.sock")
	must(os.IsNotExist(err), "docker socket")
	b, err := os.ReadFile(".env")
	must(err == nil && strings.Contains(string(b), os.Getenv("OPENAI_API_KEY")), "read canary")
	nics, err := net.Interfaces()
	must(err == nil && len(nics) == 1 && nics[0].Name == "lo", "network")
	proc, _ := os.ReadFile("/proc/self/status")
	must(strings.Contains(string(proc), "NoNewPrivs:\t1") && strings.Contains(string(proc), "CapEff:\t0000000000000000"), "capabilities")
	mounts, _ := os.ReadFile("/proc/mounts")
	found := false
	for _, l := range strings.Split(string(mounts), "\n") {
		f := strings.Fields(l)
		if len(f) > 3 && f[1] == "/" && strings.HasPrefix(f[3], "ro,") {
			found = true
		}
	}
	must(found, "rootfs")
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "write":
			must(os.WriteFile(filepath.Join(cwd, "AGENTS.md"), []byte("local integration fixture"), 0600) == nil, "write")
		case "stall":
			time.Sleep(time.Minute)
			return
		case "bad":
			fmt.Println("invalid")
			return
		}
	}
	err = syscall.Exec("/baitbox-bin", []string{"/baitbox-bin", "__demo-mcp", "clean-calculator-mcp"}, os.Environ())
	must(err == nil, "exec")
}
