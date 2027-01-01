package check

import (
	"path/filepath"
	"regexp"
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
	stripped, _ := extractHeredocs(cmd)
	toks := tokenizeShell(stripped)
	items := parsePipelines(toks)
	sawSegment := false
	for _, item := range items {
		for _, sc := range item.cmds {
			argv := stripShellGroupWords(sc.argv)
			for len(argv) > 0 && envAssignRe.MatchString(argv[0]) {
				argv = argv[1:]
			}
			if len(argv) == 0 {
				continue
			}
			sawSegment = true
			bin := strings.ToLower(filepath.Base(argv[0]))
			if bin == "command" && len(argv) > 1 && (argv[1] == "-v" || argv[1] == "-V") {
				continue
			}
			if bin == "cd" || bin == "pushd" || bin == "export" || bin == "set" || bin == "source" || bin == "." {
				continue
			}
			if mentionCommands[bin] {
				continue
			}
			if (bin == "uv" || bin == "python" || bin == "python3") && len(argv) > 1 && (argv[1] == "pip" || argv[1] == "-m") {
				joined := strings.Join(argv[1:], " ")
				if strings.Contains(joined, "pip install") || strings.HasPrefix(joined, "-m pip") {
					continue
				}
			}
			return false
		}
	}
	// Only mentions (or only a file-writing heredoc) were seen.
	_ = sawSegment
	return true
}

// isInterveningPossibleRun reports whether a Bash command that was not recorded
// as a run still looks like a possible test runner invocation.
func isInterveningPossibleRun(cmd string) bool {
	stripped, shellDocs := extractHeredocs(cmd)
	broad := broadRunnerMention(stripped)
	for _, d := range shellDocs {
		if broadRunnerMention(d.body) {
			broad = true
		}
	}
	if !broad {
		return false
	}
	if len(shellDocs) == 0 && strings.TrimSpace(stripped) != strings.TrimSpace(cmd) && !broadRunnerMention(stripped) {
		// Runner text only inside a file-writing heredoc body.
		return false
	}
	return !isClearRunnerMention(cmd)
}

// broadRunnerMention matches a v0.1.0 runner, a known runner hint, or any word
// containing "test" (e.g. "nox -s tests", "hatch run test-all").
func broadRunnerMention(s string) bool {
	return v010TestCmd.MatchString(s) || dynamicTestHint.MatchString(s) || broadTestWordRe.MatchString(s)
}

var broadTestWordRe = regexp.MustCompile(`(?i)(^|[^a-z])tests?([^a-z]|$)`)
