// Package redact prepares diagnostic fields for display. The original
// arguments and requests remain available to the detector, never to this log.
package redact

import (
	"net/url"
	"strings"
)

// URL keeps the destination and route but drops credentials, query values
// and fragments. The path itself can still be sensitive.
func URL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" {
		return "[redacted URL]"
	}
	u.User, u.Fragment, u.RawFragment = nil, "", ""
	if u.RawQuery != "" {
		u.RawQuery = "redacted"
	}
	return u.String()
}

func sensitive(name string) bool {
	name = strings.ReplaceAll(strings.ToLower(strings.TrimLeft(name, "-")), "_", "-")
	for _, key := range []string{"token", "api-key", "apikey", "password", "passwd", "secret", "access-key", "access-key-id", "authorization", "auth", "cookie", "credential", "credentials", "private-key", "header"} {
		if name == key || strings.HasSuffix(name, "-"+key) {
			return true
		}
	}
	return false
}

// Command preserves ordinary arguments and obscures common credential
// options. A free-form command string is not a safe place for secrets.
func Command(args []string) string {
	clean := make([]string, len(args))
	maskNext := false
	for i, arg := range args {
		if maskNext {
			clean[i] = "[redacted]"
			maskNext = false
			continue
		}
		key, value, assignment := strings.Cut(arg, "=")
		switch {
		case assignment && sensitive(key):
			clean[i] = key + "=[redacted]"
		case !assignment && (strings.HasPrefix(key, "-") && sensitive(key) || key == "-H" || key == "-c" || key == "--command" || key == "-e" || key == "--eval"):
			clean[i], maskNext = key, true
		case strings.Contains(arg, "://"):
			if assignment && strings.HasPrefix(key, "-") {
				clean[i] = key + "=" + URL(value)
			} else {
				clean[i] = URL(arg)
			}
		default:
			clean[i] = arg
		}
	}
	return strings.Join(clean, " ")
}
