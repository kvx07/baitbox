//go:build linux || dragonfly || openbsd || solaris

package fsmon

import (
	"io/fs"
	"syscall"
	"time"
)

func accessTime(info fs.FileInfo) time.Time {
	return time.Unix(0, info.Sys().(*syscall.Stat_t).Atim.Nano())
}
