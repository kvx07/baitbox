//go:build !darwin && !freebsd && !netbsd && !linux && !dragonfly && !openbsd && !solaris && !windows

package fsmon

import (
	"io/fs"

	"time"
)

func accessTime(info fs.FileInfo) time.Time { return time.Time{} }
