package check

import (
	"path/filepath"
	"strings"
)

// mentionCommands are commands that only mention a runner name without running it.
var mentionCommands = map[string]bool{
	"echo": true, "printf": true, "grep": true, "egrep": true, "fgrep": true, "rg": true,
	"which": true, "type": true, "cat": true, "ls": true, "head": true, "tail": true,
	"less": true, "more": true, "sed": true, "awk": true, "find": true, "wc": true,
	"pip": true, "pip3": true, "pipx": true, "apt": true, "apt-get": true, "brew": true,
	"git": true, "man": true, "touch": true, "rm": true, "mkdir": true, "cp": true, "mv": true,
}

// isClearRunnerMention reports whether a command only mentions a runner
// (pip install, grep, echo, command -v, which, a file-writing heredoc, ...).
func isClearRunnerMention(cmd string) bool {
	return isClearRunnerMentionDepth(cmd, 0)
}

func isMentionWords(argv []string) bool {
	bin := strings.ToLower(filepath.Base(argv[0]))
	if bin == "command" && len(argv) > 1 && (argv[1] == "-v" || argv[1] == "-V") {
		return true
	}
	if bin == "cd" || bin == "pushd" || bin == "export" || bin == "set" || bin == "source" || bin == "." {
		return true
	}
	if mentionCommands[bin] {
		return true
	}
	if (bin == "uv" || bin == "python" || bin == "python3") && len(argv) > 1 && (argv[1] == "pip" || argv[1] == "-m") {
		joined := strings.Join(argv[1:], " ")
		if strings.Contains(joined, "pip install") || strings.HasPrefix(joined, "-m pip") {
			return true
		}
	}
	return false
}

func isClearRunnerMentionDepth(cmd string, depth int) bool {
	if depth > maxShellRecurseDepth {
		return false
	}
	stripped, shellDocs := extractHeredocs(cmd)
	if depth > 0 {
		for _, d := range shellDocs {
			if !isClearRunnerMentionDepth(d.body, depth+1) {
				return false
			}
		}
	}
	toks := tokenizeShell(stripped)
	items := parsePipelines(toks)
	for _, item := range items {
		for _, sc := range item.cmds {
			prefix := stripCommandPrefix(commandTokens(sc))
			argv := tokenValues(prefix)
			if len(argv) == 0 {
				continue
			}
			if isMentionWords(argv) {
				continue
			}
			// A for-loop header only supplies words. The loop body is parsed as
			// separate segments and must itself consist only of mentions.
			if len(prefix) >= 2 && prefix[0].val == "for" && !prefix[0].quoted &&
				(len(prefix) == 2 || (len(prefix) >= 3 && prefix[2].val == "in" && !prefix[2].quoted)) {
				inlineBody := false
				for _, t := range prefix[2:] {
					if t.val == "do" && !t.quoted {
						inlineBody = true
					}
				}
				if !inlineBody {
					continue
				}
			}
			inner := effectiveCommand(sc)
			if len(inner) == 0 {
				return false
			}
			if script, ok := extractShellDashC(inner); ok {
				if isClearRunnerMentionDepth(script, depth+1) {
					continue
				}
				return false
			}
			if isMentionWords(inner) {
				continue
			}
			return false
		}
	}
	return true
}

// isInterveningPossibleRun reports whether a Bash command that was not recorded
// as a run still looks like a possible test runner invocation.
func isInterveningPossibleRun(cmd string) bool {
	stripped, shellDocs := extractHeredocs(cmd)
	broad := normalizedRunnerHint(stripped, 0)
	for _, d := range shellDocs {
		if normalizedRunnerHint(d.body, 0) {
			broad = true
		}
	}
	if !broad {
		return false
	}
	if len(shellDocs) == 0 && strings.TrimSpace(stripped) != strings.TrimSpace(cmd) && !normalizedRunnerHint(stripped, 0) {
		// Runner text only inside a file-writing heredoc body.
		return false
	}
	return !isClearRunnerMention(cmd)
}

// broadRunnerMention matches v0.1.0's runner regex or a known runner hint.
func broadRunnerMention(s string) bool {
	return v010TestCmd.MatchString(s) || dynamicTestHint.MatchString(s)
}

// normalizedRunnerHint extends the textual runner hints to the command words
// remaining after shared assignment removal and wrapper unwrapping.
func normalizedRunnerHint(s string, depth int) bool {
	if broadRunnerMention(s) {
		return true
	}
	if depth > maxShellRecurseDepth {
		return false
	}
	for _, item := range parsePipelines(tokenizeShell(s)) {
		for _, sc := range item.cmds {
			argv := effectiveCommand(sc)
			if len(argv) == 0 {
				continue
			}
			if broadRunnerMention(strings.Join(argv, " ")) {
				return true
			}
			if script, ok := extractShellDashC(argv); ok {
				stripped, docs := extractHeredocs(script)
				// Only inspect the executable part of nested shell scripts, but
				// preserve detection when the nested script itself is not just a mention.
				if normalizedRunnerHint(stripped, depth+1) {
					return true
				}
				for _, d := range docs {
					if normalizedRunnerHint(d.body, depth+1) {
						return true
					}
				}
			}
		}
	}
	return false
}
