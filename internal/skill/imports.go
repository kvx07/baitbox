package skill

import (
	"regexp"
	"strings"
)

var (
	// Only bind explicit Node file API imports. A local function named
	// "load" or "save" in a validation test is not evidence of file access.
	fsImport = regexp.MustCompile(`(?m)^\s*(?:import\s*\{([^{}]*)\}\s*from\s*|(?:const|let|var)\s*\{([^{}]*)\}\s*=\s*require\s*\(\s*)["'](?:node:)?fs(?:/promises)?["']`)
	fsRename = regexp.MustCompile(`^\s*((?:read|write|append|copy)File(?:Sync)?|create(?:Read|Write)Stream|open(?:Sync)?)\s*(?:\bas\b|:)\s*([a-zA-Z_$][\w$]*)\s*$`)
	jsToken  = regexp.MustCompile(`//[^\n]*|(?s:/\*.*?\*/)|` + stringLiteral.String() + `|[a-zA-Z_$][\w$]*[ \t]*\(`)
)

// Resolve common ESM and destructured CommonJS aliases on the scanner's
// copy only. The original text and line layout are used for the report.
func resolveImports(content, ext string) string {
	switch ext {
	case ".ts", ".js", ".jsx", ".tsx", ".mjs", ".cjs":
	default:
		return content
	}
	if !strings.Contains(content, "fs") {
		return content
	}
	var aliases map[string]string
	for _, m := range fsImport.FindAllStringSubmatch(content, -1) {
		for _, item := range strings.Split(m[1]+m[2], ",") {
			if bind := fsRename.FindStringSubmatch(item); bind != nil {
				if aliases == nil {
					aliases = make(map[string]string)
				}
				aliases[bind[2]] = bind[1]
			}
		}
	}
	if len(aliases) == 0 {
		return content
	}
	return jsToken.ReplaceAllStringFunc(content, func(token string) string {
		if strings.HasSuffix(token, "(") {
			if name, ok := aliases[strings.TrimSpace(token[:len(token)-1])]; ok {
				return name + "("
			}
		}
		return token
	})
}
