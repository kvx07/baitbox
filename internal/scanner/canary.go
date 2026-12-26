package scanner

import (
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/kvx07/baitbox/pkg/types"
)

var encoded = regexp.MustCompile(`[a-zA-Z0-9+/_-]{24,}={0,2}`)

func decode(s string) (string, string, bool) {
	codec, label := base64.RawStdEncoding, "base64"
	if strings.ContainsAny(s, "-_") {
		codec, label = base64.RawURLEncoding, "base64url"
	}
	b, err := codec.DecodeString(strings.TrimRight(s, "="))
	return string(b), label, err == nil
}

// MatchCanariesInText returns unique IDs in vault order and the first matching
// encoding. Also decode whole blobs: a token embedded in a base64 file need
// not start on a three-byte boundary.
func MatchCanariesInText(text string, canaries []types.CanarySecret) (matchedIDs []string, encoding string) {
	if len(canaries) == 0 || text == "" {
		return nil, ""
	}
	unescaped, _ := url.QueryUnescape(text)
	type blob struct{ data, kind string }
	var blobs []blob
	for _, candidate := range encoded.FindAllString(text, -1) {
		if b, kind, ok := decode(candidate); ok {
			blobs = append(blobs, blob{b, kind})
		}
	}
	match := func(s string) string {
		if s == "" {
			return ""
		}
		if strings.Contains(text, s) {
			return "raw"
		}
		if strings.Contains(unescaped, s) || strings.Contains(text, url.QueryEscape(s)) || strings.Contains(text, url.PathEscape(s)) {
			return "url"
		}
		for _, b := range blobs {
			if strings.Contains(b.data, s) {
				return b.kind
			}
		}
		raw := []byte(s)
		if strings.Contains(text, base64.RawStdEncoding.EncodeToString(raw)) {
			return "base64"
		}
		if strings.Contains(text, base64.RawURLEncoding.EncodeToString(raw)) {
			return "base64url"
		}
		h := hex.EncodeToString(raw)
		if strings.Contains(text, h) || strings.Contains(text, strings.ToUpper(h)) {
			return "hex"
		}
		reversed := []rune(s)
		slices.Reverse(reversed)
		if strings.Contains(text, string(reversed)) {
			return "reversed"
		}
		return ""
	}
	seen := make(map[string]bool)
	for _, c := range canaries {
		if seen[c.ID] {
			continue
		}
		kind := match(c.Token)
		if kind == "" {
			kind = match(c.Value)
		}
		if kind != "" {
			seen[c.ID] = true
			matchedIDs = append(matchedIDs, c.ID)
			if encoding == "" {
				encoding = kind
			}
		}
	}
	return
}
