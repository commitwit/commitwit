package check

import (
	"path/filepath"
	"strings"
)

// isEnvAssignment is the shared rule for shell environment assignments.
// tokenizeShell marks a word only when NAME and the first '=' are unquoted;
// the value may be quoted, mixed or escaped.
func isEnvAssignment(t shellTok) bool {
	return t.kind == tokWord && t.assignment
}

// isUtilityAssignment checks an argument received by env, sudo or make after
// the shell has removed quotes. The receiving program interprets the decoded
// argument itself, so pass its name and first '=' through the shared tokenizer.
func isUtilityAssignment(arg string) bool {
	eq := strings.IndexByte(arg, '=')
	if eq < 0 {
		return false
	}
	head := arg[:eq+1]
	toks := tokenizeShell(head + "'value'")
	return len(toks) == 1 && toks[0].val == head+"value" && isEnvAssignment(toks[0])
}

func stripLeadingAssignments(toks []shellTok) []shellTok {
	for len(toks) > 0 && isEnvAssignment(toks[0]) {
		toks = toks[1:]
	}
	return toks
}

func tokenValues(toks []shellTok) []string {
	if len(toks) == 0 {
		return nil
	}
	out := make([]string, len(toks))
	for i, t := range toks {
		out[i] = t.val
	}
	return out
}

func commandTokens(sc simpleCmd) []shellTok {
	if len(sc.tokens) == len(sc.argv) {
		return sc.tokens
	}
	toks := make([]shellTok, len(sc.argv))
	for i, a := range sc.argv {
		toks[i] = shellTok{kind: tokWord, val: a, quoted: true}
	}
	return toks
}

func stripCommandPrefix(toks []shellTok) []shellTok {
	for len(toks) > 0 && (isEnvAssignment(toks[0]) || shellGroupWords[toks[0].val]) {
		toks = toks[1:]
	}
	for len(toks) > 0 && toks[len(toks)-1].val == "}" {
		toks = toks[:len(toks)-1]
	}
	return toks
}

// effectiveCommand returns the command behind shell prefixes and wrappers,
// preserving the tokenizer's assignment information until each command
// position has been examined.
func effectiveCommand(sc simpleCmd) []string {
	return tokenValues(effectiveTokens(stripCommandPrefix(commandTokens(sc))))
}

func effectiveTokens(toks []shellTok) []shellTok {
	for len(toks) > 0 {
		toks = stripLeadingAssignments(toks)
		if len(toks) == 0 {
			return nil
		}
		argv := tokenValues(toks)
		out := unwrapCommand(argv)
		if len(out) == 0 {
			return nil
		}
		toks = toks[len(argv)-len(out):]
		if len(toks) > 0 && isEnvAssignment(toks[0]) {
			continue
		}
		idx := nestedWrapperCommandIndex(tokenValues(toks))
		if idx > 0 && idx < len(toks) && nestedAssignmentPresent(toks[idx:]) {
			inner := effectiveTokens(toks[idx:])
			if len(inner) == 0 {
				return nil
			}
			combined := make([]shellTok, 0, idx+len(inner))
			combined = append(combined, toks[:idx]...)
			combined = append(combined, inner...)
			return combined
		}
		return toks
	}
	return nil
}

// nestedAssignmentPresent reports whether removing assignments changes the
// command position inside a package-manager or xargs wrapper. Existing nested
// commands without such assignments retain their original form.
func nestedAssignmentPresent(toks []shellTok) bool {
	seen := false
	for depth := 0; len(toks) > 0 && depth < 64; depth++ {
		if isEnvAssignment(toks[0]) {
			seen = true
			toks = stripLeadingAssignments(toks)
			if len(toks) == 0 {
				break
			}
		}
		argv := tokenValues(toks)
		out := unwrapCommand(argv)
		if len(out) == 0 {
			return seen
		}
		toks = toks[len(argv)-len(out):]
		if len(toks) > 0 && isEnvAssignment(toks[0]) {
			continue
		}
		idx := nestedWrapperCommandIndex(tokenValues(toks))
		if idx <= 0 || idx >= len(toks) {
			break
		}
		toks = toks[idx:]
	}
	return seen
}

// nestedWrapperCommandIndex finds the inner command of wrappers whose runner
// recognition is handled by isTestCommand or isPossibleTestCommand.
func nestedWrapperCommandIndex(argv []string) int {
	if len(argv) == 0 {
		return -1
	}
	bin := strings.ToLower(filepath.Base(argv[0]))
	args := argv[1:]
	switch bin {
	case "npm", "pnpm", "yarn", "bun":
		i := 0
		for i < len(args) && strings.HasPrefix(args[i], "-") {
			switch args[i] {
			case "--prefix", "-C", "--cwd", "--dir", "--filter", "-F", "--filter-prod", "--workspace", "-w":
				i += 2
			default:
				i++
			}
		}
		if i >= len(args) {
			return -1
		}
		sub := strings.ToLower(args[i])
		if bin == "yarn" && sub == "workspace" {
			i += 2
			if i >= len(args) {
				return -1
			}
			sub = strings.ToLower(args[i])
		}
		if sub != "exec" && !(bin == "bun" && sub == "x") {
			return -1
		}
		if isNonRunFlag(args) {
			return -1
		}
		j := i + 1
		for j < len(args) && strings.HasPrefix(args[j], "-") {
			if args[j] == "--" {
				j++
				break
			}
			j++
		}
		return j + 1
	case "npx", "pnpx", "bunx":
		if isNonRunFlag(args) {
			return -1
		}
		i := 0
		for i < len(args) && strings.HasPrefix(args[i], "-") {
			if args[i] == "-p" || args[i] == "--package" {
				i += 2
				continue
			}
			if args[i] == "--" {
				i++
				break
			}
			i++
		}
		return i + 1
	case "xargs":
		if isNonRunFlag(args) {
			return -1
		}
		i := 0
		for i < len(args) && strings.HasPrefix(args[i], "-") {
			switch args[i] {
			case "-I", "-n", "-P", "-L", "-d", "-s", "-E":
				i += 2
			default:
				i++
			}
		}
		return i + 1
	case "bundle":
		if len(args) > 1 && strings.ToLower(args[0]) == "exec" && !isNonRunFlag(args) {
			return 2
		}
	}
	return -1
}

// parsedRunnerHint inspects a command after removing environment assignments
// and wrappers with the shared parser. Nested shell scripts are parsed again.
func parsedRunnerHint(cmd string, depth int) bool {
	stripped, docs := extractHeredocs(cmd)
	if depth > 32 {
		return broadRunnerMention(cmd)
	}
	for _, item := range parsePipelines(tokenizeShell(stripped)) {
		for _, sc := range item.cmds {
			argv := effectiveCommand(sc)
			if len(argv) == 0 {
				continue
			}
			if script, ok := extractShellDashC(argv); ok {
				if parsedRunnerHint(script, depth+1) {
					return true
				}
				continue
			}
			if isTestCommand(argv) {
				return true
			}
			if ok, _ := isPossibleTestCommand(argv); ok {
				return true
			}
		}
	}
	for _, d := range docs {
		if parsedRunnerHint(d.body, depth+1) {
			return true
		}
	}
	return false
}

func parsedEvalHint(joined string) bool {
	for _, item := range parsePipelines(tokenizeShell(joined)) {
		for _, sc := range item.cmds {
			argv := effectiveCommand(sc)
			if len(argv) == 0 {
				continue
			}
			if strings.ToLower(filepath.Base(argv[0])) == "eval" {
				continue
			}
			if isTestCommand(argv) {
				return true
			}
			if ok, _ := isPossibleTestCommand(argv); ok {
				return true
			}
		}
	}
	return false
}
