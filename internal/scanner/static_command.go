package scanner

import (
	"regexp"
	"slices"
	"strings"
)

const (
	shellProgram = `/?(?:[\w.-]+/)*(?:ba|da|z|k|a)?sh`
	otherFlag    = `-(?:-[\w-]+|[abd-zA-Z]+)`
	commandFlag  = `-[a-zA-Z]*c[a-zA-Z]*`
)

var (
	// Match only command positions. Wrappers may consume flags and option
	// values, but never arbitrary positional words (e.g. env echo sh -c).
	shellInvocation = regexp.MustCompile(`(?:^|[\n;|&(])[ \t]*` +
		`(?:(?:if|then|else|elif|while|until|do|!|\{|time|[A-Za-z_]\w*=(?:"[^"]*"|'[^']*'|[^ \t;|&]*))\s+|` +
		`(?:(?:/\w+)*/)?(?:exec|command|builtin|sudo|env|nohup|xargs|timeout|nice|setsid)\s+` +
		`(?:(?:-(?:[uagnpI]|-user|-group)\s+\S+|--?[\w=.-]+|\d+(?:\.\d+)?[smhd]?)\s+)*)*` +
		`(?:eval(?:[ \t]+--)?|` + shellProgram + `[ \t]+(?:` + otherFlag + `[ \t]+)*` + commandFlag + `)[ \t]+$`)
	shellExecutable = regexp.MustCompile(`^['"\x60]` + shellProgram + `['"\x60]$`)
	shellOtherFlag  = regexp.MustCompile(`^['"\x60]` + otherFlag + `['"\x60]$`)
	shellOption     = regexp.MustCompile(`^['"\x60]` + commandFlag + `['"\x60]$`)
)

// commandArgument checks the bounded context of the literal containing '>'.
// The target filename is omitted from literal, but its quotes are intact.
// Only the command slot of a shell invocation interprets redirections. Later
// arguments to sh -c, for example, are positional parameters.
func (lang syntax) commandArgument(prefix, literal string) bool {
	if lang == shellScript || lang == powerShell {
		return shellInvocation.MatchString(prefix)
	}
	if lang == mixed && shellInvocation.MatchString(prefix) {
		return true
	}

	tokens := callToken.FindAllString(prefix, -1)
	open := enclosingCall(tokens)
	if open < 1 {
		return false
	}
	name, args := tokens[open-1], tokens[open+1:]
	if lang == python || lang == mixed {
		if len(args) >= 2 && args[0] == "args" && args[1] == "=" {
			args = args[2:]
		}
		if n := len(args); n > 0 {
			switch strings.ToLower(args[n-1]) {
			case "r", "f", "b", "u", "fr", "rf":
				args = args[:n-1]
			}
		}
	}
	if len(args) == 0 {
		switch name {
		case "exec", "execSync", "system", "popen", "spawn", "spawnSync":
			return true
		case "run", "Popen", "call", "check_call", "check_output":
			if lang != python && lang != mixed {
				return name == "run"
			}
			// Preserve existing run/Popen detections when the bounded
			// window ends before any shell option is visible.
			return pythonShellEnabled(literal[lang.literalEnd(literal, 0):], name == "run" || name == "Popen")
		}
		return false
	}
	return shellArgv(name, args)
}

// Skip completed calls such as context.Background() before the executable.
func enclosingCall(tokens []string) int {
	depth := 0
	for i := len(tokens) - 1; i >= 0; i-- {
		switch tokens[i] {
		case ")":
			depth++
		case "(":
			if depth == 0 {
				return i
			}
			depth--
		}
	}
	return -1
}

func shellArgv(name string, args []string) bool {
	// Go accepts variadic arguments. Node wraps just the options in an
	// array, while Python puts the executable in the list as well.
	option := 2
	switch name {
	case "CommandContext":
		comma := slices.Index(args, ",")
		if comma < 1 {
			return false
		}
		args = args[comma+1:]
	case "Command":
	case "spawn", "spawnSync", "execFile", "execFileSync":
		if len(args) < 3 || args[2] != "[" {
			return false
		}
		option++
	case "run", "Popen", "call", "check_call", "check_output":
		if args[0] != "[" {
			return false
		}
		args = args[1:]
	default:
		return false
	}
	// Allow other options before -c, never a positional argument or an
	// earlier -c whose command slot has already been filled.
	for option+1 < len(args) && shellOtherFlag.MatchString(args[option]) && args[option+1] == "," {
		option += 2
	}
	return len(args) == option+2 && args[1] == "," && args[option+1] == "," &&
		shellExecutable.MatchString(args[0]) && shellOption.MatchString(args[option])
}

// Look only at sibling keyword arguments. A quoted example or an option on
// a separate call does not enable a shell for this subprocess.
func pythonShellEnabled(tail string, fallback bool) bool {
	tokens := callToken.FindAllString(tail, -1)
	depth := 0
	for i, token := range tokens {
		switch token {
		case "(", "[", "{":
			depth++
		case ")", "]", "}":
			if depth == 0 {
				return fallback
			}
			depth--
		case ",":
			if depth == 0 && i+3 < len(tokens) && tokens[i+1] == "shell" && tokens[i+2] == "=" {
				switch tokens[i+3] {
				case "False", "None", "0":
					return false
				case "True", "1":
					return true
				}
				return fallback
			}
		}
	}
	return fallback
}
