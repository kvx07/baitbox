package vault

import (
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"slices"
	"strings"

	"github.com/kvx07/baitbox/pkg/types"
)

// MatchCanaries returns every ID once. For mixed payloads, prefer the first
// matching representation (raw, URL, base64, hex, reversed).
func (v *Vault) MatchCanaries(data string) (ids []string, encoding string) {
	seen := make(map[string]bool)
	add := func(c types.CanarySecret, how string) {
		if !seen[c.ID] {
			seen[c.ID] = true
			ids = append(ids, c.ID)
			if encoding == "" {
				encoding = how
			}
		}
	}
	plain := func(s, how string) {
		for _, c := range v.Canaries {
			if !seen[c.ID] && (c.Token != "" && strings.Contains(s, c.Token) || c.Value != "" && strings.Contains(s, c.Value)) {
				add(c, how)
			}
		}
	}
	plain(data, "raw")
	if len(seen) == len(v.Canaries) {
		return
	}
	variants := []string{data}
	decoded := unescape(data)
	if decoded != data {
		plain(decoded, "url")
		variants = append(variants, decoded)
	}

	// Skip runs too short to hold even the smallest watermark.
	shortest := len(data) + 1
	for _, c := range v.Canaries {
		if c.Token != "" {
			shortest = min(shortest, len(c.Token))
		}
		if c.Value != "" {
			shortest = min(shortest, len(c.Value))
		}
	}
	// Search both the original (literal '+' in base64) and the URL-decoded
	// representation, which may contain percent-escaped base64 padding.
	for _, s := range variants {
		for _, c := range v.Canaries {
			if seen[c.ID] {
				continue
			}
			for _, value := range []string{c.Token, c.Value} {
				if value == "" || len(value) > len(s) {
					continue
				}
				if strings.Contains(s, base64.RawStdEncoding.EncodeToString([]byte(value))) ||
					strings.Contains(s, base64.RawURLEncoding.EncodeToString([]byte(value))) {
					add(c, "base64")
					break
				}
			}
		}
		// A longer encoded document changes the alignment of every nested
		// watermark. Decode whole runs even when their final padding is absent.
		runs(s, isBase64, func(run string) {
			if base64.RawStdEncoding.DecodedLen(len(run)) < shortest {
				return
			}
			// URL path prefixes can themselves be valid base64. Normalize
			// both alphabets and try each possible quartet boundary.
			run = strings.ReplaceAll(strings.ReplaceAll(run, "-", "+"), "_", "/")
			for offset := range min(4, len(run)) {
				buf, _ := base64.RawStdEncoding.DecodeString(run[offset:])
				plain(string(buf), "base64")
			}
		})
	}
	runs(decoded, isHex, func(run string) {
		if hex.DecodedLen(len(run)) < shortest {
			return
		}
		// Also handle a hex string embedded after an odd number of hex digits.
		for offset := range 2 {
			buf, _ := hex.DecodeString(run[offset:])
			plain(string(buf), "hex")
		}
	})
	for _, c := range v.Canaries {
		if seen[c.ID] {
			continue
		}
		for _, s := range []string{c.Token, c.Value} {
			if s == "" || len(s) > len(data) {
				continue
			}
			r := []rune(s)
			slices.Reverse(r)
			if strings.Contains(data, string(r)) || strings.Contains(decoded, string(r)) {
				add(c, "reversed")
				break
			}
		}
	}
	return
}

// A malformed escape in one field must not suppress the rest of the request.
func unescape(s string) string {
	if decoded, err := url.QueryUnescape(s); err == nil {
		return decoded
	}
	var b strings.Builder
	for len(s) > 0 {
		n := strings.IndexAny(s, "&\r\n ")
		if n < 0 {
			n = len(s)
		}
		if part, err := url.QueryUnescape(s[:n]); err == nil {
			b.WriteString(part)
		} else {
			b.WriteString(s[:n])
		}
		s = s[n:]
		if len(s) > 0 {
			b.WriteByte(s[0])
			s = s[1:]
		}
	}
	return b.String()
}

func runs(s string, valid func(byte) bool, visit func(string)) {
	start := 0
	for i := 0; i < len(s); i++ {
		if !valid(s[i]) {
			if i > start {
				visit(s[start:i])
			}
			start = i + 1
		}
	}
	if start < len(s) {
		visit(s[start:])
	}
}

func isHex(b byte) bool {
	return b >= '0' && b <= '9' || b >= 'a' && b <= 'f' || b >= 'A' && b <= 'F'
}
func isBase64(b byte) bool {
	return b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b == '-' || b == '_' || b == '+' || b == '/'
}
