package check

import (
	"path/filepath"
	"regexp"
	"strings"
)

type shellTokKind int

const (
	tokWord shellTokKind = iota
	tokSemi
	tokNewline
	tokAnd
	tokOr
	tokPipe
	tokAmp
	tokLParen
	tokRParen
	tokRedir
)

type shellTok struct {
	kind   shellTokKind
	val    string
	quoted bool
}

type simpleCmd struct {
	argv []string
}

type pipelineItem struct {
	cmds       []simpleCmd
	followedBy shellTokKind
	hasNext    bool
}

var (
	envAssignRe = regexp.MustCompile("^[A-Za-z_][A-Za-z0-9_]*=")
	pythonBinRe = regexp.MustCompile("^python([0-9]+(\\.[0-9]+)*)?$")
)

type pendingHeredoc struct {
	delim     string
	stripTabs bool
}

// stripHeredocs removes heredoc bodies and closing delimiter lines from a shell
// command so text inside a heredoc (e.g. "cat <<EOF\npytest\nEOF") is never
// mistaken for an executed command.
func stripHeredocs(cmd string) string {
	lines := strings.Split(cmd, "\n")
	var out []string
	var pending []pendingHeredoc

	for _, rawLine := range lines {
		line := strings.TrimSuffix(rawLine, "\r")
		if len(pending) > 0 {
			check := line
			if pending[0].stripTabs {
				check = strings.TrimLeft(check, "\t")
			}
			if check == pending[0].delim {
				pending = pending[1:]
			}
			continue
		}

		// Scan this command line for unquoted << delimiters.
		inSingle := false
		inDouble := false
		atWordStart := true
		for i := 0; i < len(line); i++ {
			c := line[i]
			if inSingle {
				if c == '\'' {
					inSingle = false
				}
				continue
			}
			if inDouble {
				if c == '\\' && i+1 < len(line) {
					i++
					continue
				}
				if c == '"' {
					inDouble = false
				}
				continue
			}
			if c == '\\' && i+1 < len(line) {
				i++
				atWordStart = false
				continue
			}
			if c == '\'' {
				inSingle = true
				atWordStart = false
				continue
			}
			if c == '"' {
				inDouble = true
				atWordStart = false
				continue
			}
			if c == '#' && atWordStart {
				break
			}
			if c == '<' && i+1 < len(line) && line[i+1] == '<' {
				if i+2 < len(line) && line[i+2] == '<' {
					// Here-string (<<<), not a heredoc.
					i += 2
					atWordStart = false
					continue
				}
				j := i + 2
				stripTabs := false
				if j < len(line) && line[j] == '-' {
					stripTabs = true
					j++
				}
				for j < len(line) && (line[j] == ' ' || line[j] == '\t') {
					j++
				}
				var delim strings.Builder
				for j < len(line) {
					ch := line[j]
					if ch == ' ' || ch == '\t' || ch == ';' || ch == '&' || ch == '|' || ch == '<' || ch == '>' || ch == '(' || ch == ')' {
						break
					}
					if ch == '\'' {
						j++
						for j < len(line) && line[j] != '\'' {
							delim.WriteByte(line[j])
							j++
						}
						if j < len(line) {
							j++
						}
						continue
					}
					if ch == '"' {
						j++
						for j < len(line) && line[j] != '"' {
							if line[j] == '\\' && j+1 < len(line) {
								j++
							}
							delim.WriteByte(line[j])
							j++
						}
						if j < len(line) {
							j++
						}
						continue
					}
					if ch == '\\' && j+1 < len(line) {
						j++
						delim.WriteByte(line[j])
						j++
						continue
					}
					delim.WriteByte(ch)
					j++
				}
				if delim.Len() > 0 {
					pending = append(pending, pendingHeredoc{delim: delim.String(), stripTabs: stripTabs})
				}
				i = j - 1
				atWordStart = false
				continue
			}
			atWordStart = (c == ' ' || c == '\t' || c == ';' || c == '&' || c == '|' || c == '(' || c == ')')
		}

		out = append(out, line)
	}
	return strings.Join(out, "\n")
}

// tokenizeShell lexes a shell command (with heredoc bodies already stripped)
// into words and control/redirection operators, respecting quotes and comments.
func tokenizeShell(cmd string) []shellTok {
	var toks []shellTok
	n := len(cmd)
	i := 0
	for i < n {
		c := cmd[i]
		if c == ' ' || c == '\t' || c == '\r' {
			i++
			continue
		}
		if c == '\n' {
			toks = append(toks, shellTok{kind: tokNewline, val: "\n"})
			i++
			continue
		}
		if c == '#' {
			for i < n && cmd[i] != '\n' {
				i++
			}
			continue
		}
		if c == ';' {
			toks = append(toks, shellTok{kind: tokSemi, val: ";"})
			i++
			continue
		}
		if c == '(' {
			toks = append(toks, shellTok{kind: tokLParen, val: "("})
			i++
			continue
		}
		if c == ')' {
			toks = append(toks, shellTok{kind: tokRParen, val: ")"})
			i++
			continue
		}
		if c == '&' {
			if i+1 < n && cmd[i+1] == '&' {
				toks = append(toks, shellTok{kind: tokAnd, val: "&&"})
				i += 2
				continue
			}
			if i+1 < n && cmd[i+1] == '>' {
				end := i + 2
				if end < n && cmd[end] == '>' {
					end++
				}
				toks = append(toks, shellTok{kind: tokRedir, val: cmd[i:end]})
				i = end
				continue
			}
			toks = append(toks, shellTok{kind: tokAmp, val: "&"})
			i++
			continue
		}
		if c == '|' {
			if i+1 < n && cmd[i+1] == '|' {
				toks = append(toks, shellTok{kind: tokOr, val: "||"})
				i += 2
				continue
			}
			if i+1 < n && cmd[i+1] == '&' {
				toks = append(toks, shellTok{kind: tokPipe, val: "|&"})
				i += 2
				continue
			}
			toks = append(toks, shellTok{kind: tokPipe, val: "|"})
			i++
			continue
		}
		if c == '>' || c == '<' {
			start := i
			i++
			if i < n && cmd[i] == c {
				i++
				if c == '<' && i < n && (cmd[i] == '<' || cmd[i] == '-') {
					i++
				}
			} else if i < n && cmd[i] == '&' {
				i++
				for i < n && ((cmd[i] >= '0' && cmd[i] <= '9') || cmd[i] == '-') {
					i++
				}
			}
			toks = append(toks, shellTok{kind: tokRedir, val: cmd[start:i]})
			continue
		}

		// Read a word (or fd-prefixed redirection like 2>&1, 2>, 1>>).
		var sb strings.Builder
		quoted := false
		start := i
		for i < n {
			ch := cmd[i]
			if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' || ch == ';' || ch == '&' || ch == '|' || ch == '(' || ch == ')' {
				break
			}
			if (ch == '>' || ch == '<') && !quoted {
				prefix := cmd[start:i]
				if len(prefix) > 0 && isAllDigits(prefix) {
					sb.WriteByte(ch)
					i++
					if i < n && cmd[i] == ch {
						sb.WriteByte(cmd[i])
						i++
						if ch == '<' && i < n && (cmd[i] == '<' || cmd[i] == '-') {
							sb.WriteByte(cmd[i])
							i++
						}
					} else if i < n && cmd[i] == '&' {
						sb.WriteByte(cmd[i])
						i++
						for i < n && ((cmd[i] >= '0' && cmd[i] <= '9') || cmd[i] == '-') {
							sb.WriteByte(cmd[i])
							i++
						}
					}
					toks = append(toks, shellTok{kind: tokRedir, val: sb.String()})
					sb.Reset()
					goto nextTok
				}
				break
			}
			if ch == '\'' {
				quoted = true
				i++
				for i < n && cmd[i] != '\'' {
					sb.WriteByte(cmd[i])
					i++
				}
				if i < n {
					i++
				}
				continue
			}
			if ch == '"' {
				quoted = true
				i++
				for i < n && cmd[i] != '"' {
					if cmd[i] == '\\' && i+1 < n {
						next := cmd[i+1]
						if next == '"' || next == '\\' || next == '$' || next == '`' {
							i++
						}
					}
					sb.WriteByte(cmd[i])
					i++
				}
				if i < n {
					i++
				}
				continue
			}
			if ch == '\\' && i+1 < n {
				quoted = true
				i++
				sb.WriteByte(cmd[i])
				i++
				continue
			}
			sb.WriteByte(ch)
			i++
		}
		toks = append(toks, shellTok{kind: tokWord, val: sb.String(), quoted: quoted})
	nextTok:
	}
	return toks
}

func isAllDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return len(s) > 0
}

func redirTakesArg(op string) bool {
	if strings.Contains(op, ">&") || strings.Contains(op, "<&") {
		last := op[len(op)-1]
		if (last >= '0' && last <= '9') || last == '-' {
			return false
		}
	}
	return true
}

func parsePipelines(toks []shellTok) []pipelineItem {
	var items []pipelineItem
	var curCmd simpleCmd
	var curPipe []simpleCmd
	inArgs := false

	flushCmd := func() {
		if len(curCmd.argv) > 0 {
			curPipe = append(curPipe, curCmd)
			curCmd = simpleCmd{}
		}
		inArgs = false
	}

	for i := 0; i < len(toks); i++ {
		t := toks[i]
		switch t.kind {
		case tokRedir:
			if redirTakesArg(t.val) && i+1 < len(toks) && toks[i+1].kind == tokWord {
				i++
			}
		case tokWord:
			if !inArgs {
				if !t.quoted && (t.val == "!" || envAssignRe.MatchString(t.val)) {
					continue
				}
				inArgs = true
			}
			curCmd.argv = append(curCmd.argv, t.val)
		case tokPipe:
			flushCmd()
		case tokLParen:
			flushCmd()
			if len(curPipe) > 0 {
				items = append(items, pipelineItem{cmds: curPipe})
				curPipe = nil
			}
		case tokRParen:
			flushCmd()
			if len(curPipe) > 0 {
				items = append(items, pipelineItem{cmds: curPipe})
				curPipe = nil
			}
			if len(items) > 0 && i+1 < len(toks) {
				next := toks[i+1].kind
				if next == tokPipe {
					items[len(items)-1].cmds = append(items[len(items)-1].cmds, simpleCmd{argv: []string{"<subshell-pipe>"}})
				} else if next == tokSemi || next == tokNewline || next == tokAnd || next == tokOr || next == tokAmp {
					items[len(items)-1].followedBy = next
				}
			}
		case tokSemi, tokNewline, tokAnd, tokOr, tokAmp:
			flushCmd()
			if len(curPipe) > 0 {
				items = append(items, pipelineItem{cmds: curPipe, followedBy: t.kind})
				curPipe = nil
			}
		}
	}
	flushCmd()
	if len(curPipe) > 0 {
		items = append(items, pipelineItem{cmds: curPipe})
	}

	for i := range items {
		if i+1 < len(items) {
			items[i].hasNext = true
		}
	}
	return items
}

type shellAnalysis struct {
	isTest       bool
	piped        bool
	masked       bool
	maskedReason string
}

// analyzeShellCommand parses a Bash command, ignoring heredoc bodies and
// comments, to determine whether it actually invokes a test runner and whether
// the test runner's exit status is masked.
func analyzeShellCommand(cmd string) shellAnalysis {
	stripped := stripHeredocs(cmd)
	toks := tokenizeShell(stripped)
	items := parsePipelines(toks)

	var res shellAnalysis
	pipefailSet := false
	errexitSet := false

	for _, item := range items {
		for stageIdx, sc := range item.cmds {
			if len(sc.argv) == 0 {
				continue
			}
			if isSetPipefail(sc.argv) {
				pipefailSet = true
			}
			if isSetErrexit(sc.argv) {
				errexitSet = true
			}
			if !isTestCommand(sc.argv) {
				continue
			}
			res.isTest = true

			if len(item.cmds) > 1 && stageIdx < len(item.cmds)-1 {
				res.piped = true
				if !pipefailSet {
					res.masked = true
					res.maskedReason = "piped run without pipefail, exit status masked"
				}
			}
			switch item.followedBy {
			case tokOr:
				res.masked = true
				if res.maskedReason == "" {
					res.maskedReason = "masked exit status (||)"
				}
			case tokSemi:
				if item.hasNext {
					res.masked = true
					if res.maskedReason == "" {
						res.maskedReason = "masked exit status (;)"
					}
				}
			case tokNewline:
				if item.hasNext && !errexitSet {
					res.masked = true
					if res.maskedReason == "" {
						res.maskedReason = "masked exit status (subsequent command)"
					}
				}
			case tokAmp:
				res.masked = true
				if res.maskedReason == "" {
					res.maskedReason = "masked exit status (backgrounded)"
				}
			}
		}
	}
	return res
}

func isSetPipefail(argv []string) bool {
	if len(argv) < 2 || argv[0] != "set" {
		return false
	}
	for i := 1; i < len(argv); i++ {
		arg := argv[i]
		if arg == "-o" && i+1 < len(argv) && argv[i+1] == "pipefail" {
			return true
		}
		if strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--") && strings.Contains(arg[1:], "o") {
			if i+1 < len(argv) && argv[i+1] == "pipefail" {
				return true
			}
		}
	}
	return false
}

func isSetErrexit(argv []string) bool {
	if len(argv) < 2 || argv[0] != "set" {
		return false
	}
	for i := 1; i < len(argv); i++ {
		arg := argv[i]
		if arg == "-o" && i+1 < len(argv) && argv[i+1] == "errexit" {
			return true
		}
		if strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--") && strings.Contains(arg[1:], "e") {
			return true
		}
	}
	return false
}

// unwrapCommand strips transparent wrapper commands and returns the effective
// command argv. Returns nil if the wrapper is non-executing (e.g. "command -v").
func unwrapCommand(argv []string) []string {
	for len(argv) > 0 {
		bin := strings.ToLower(filepath.Base(argv[0]))
		switch bin {
		case "env":
			i := 1
			for i < len(argv) {
				a := argv[i]
				if a == "--" {
					i++
					break
				}
				if a == "-u" || a == "-C" || a == "-S" {
					i += 2
					continue
				}
				if strings.HasPrefix(a, "-") || envAssignRe.MatchString(a) {
					i++
					continue
				}
				break
			}
			argv = argv[i:]
		case "command":
			i := 1
			for i < len(argv) && strings.HasPrefix(argv[i], "-") {
				if argv[i] == "-v" || argv[i] == "-V" {
					return nil
				}
				if argv[i] == "--" {
					i++
					break
				}
				i++
			}
			argv = argv[i:]
		case "time", "nohup", "exec":
			i := 1
			for i < len(argv) && strings.HasPrefix(argv[i], "-") {
				if argv[i] == "--" {
					i++
					break
				}
				i++
			}
			argv = argv[i:]
		case "nice":
			i := 1
			for i < len(argv) && strings.HasPrefix(argv[i], "-") {
				if argv[i] == "-n" {
					i += 2
					continue
				}
				if argv[i] == "--" {
					i++
					break
				}
				i++
			}
			argv = argv[i:]
		case "timeout":
			i := 1
			for i < len(argv) && strings.HasPrefix(argv[i], "-") {
				if argv[i] == "-s" || argv[i] == "-k" || argv[i] == "--signal" || argv[i] == "--kill-after" {
					i += 2
					continue
				}
				if argv[i] == "--" {
					i++
					break
				}
				i++
			}
			if i < len(argv) {
				i++
			}
			argv = argv[i:]
		case "sudo":
			i := 1
			for i < len(argv) && strings.HasPrefix(argv[i], "-") {
				if argv[i] == "-u" || argv[i] == "-g" || argv[i] == "-C" || argv[i] == "-D" {
					i += 2
					continue
				}
				if argv[i] == "--" {
					i++
					break
				}
				i++
			}
			for i < len(argv) && envAssignRe.MatchString(argv[i]) {
				i++
			}
			argv = argv[i:]
		case "uv", "poetry", "pipenv", "pdm", "hatch", "rye":
			if len(argv) >= 3 && strings.ToLower(argv[1]) == "run" {
				i := 2
				for i < len(argv) && strings.HasPrefix(argv[i], "-") {
					if argv[i] == "--" {
						i++
						break
					}
					if argv[i] == "--with" || argv[i] == "--directory" || argv[i] == "-p" || argv[i] == "--python" {
						i += 2
						continue
					}
					i++
				}
				argv = argv[i:]
			} else {
				return argv
			}
		default:
			return argv
		}
	}
	return argv
}

// isTestCommand reports whether argv directly invokes a known test runner.
func isTestCommand(argv []string) bool {
	argv = unwrapCommand(argv)
	if len(argv) == 0 {
		return false
	}
	bin := strings.ToLower(filepath.Base(argv[0]))
	args := argv[1:]

	switch bin {
	case "pytest", "py.test", "jest", "vitest", "mocha", "rspec", "phpunit":
		return true
	case "go":
		return len(args) >= 1 && strings.ToLower(args[0]) == "test"
	case "cargo":
		i := 0
		if i < len(args) && strings.HasPrefix(args[i], "+") {
			i++
		}
		return i < len(args) && strings.ToLower(args[i]) == "test"
	case "npm", "pnpm", "yarn", "bun":
		i := 0
		for i < len(args) && strings.HasPrefix(args[i], "-") {
			if args[i] == "--prefix" || args[i] == "-C" || args[i] == "--cwd" || args[i] == "--dir" {
				i += 2
				continue
			}
			i++
		}
		if i >= len(args) {
			return false
		}
		sub := strings.ToLower(args[i])
		if sub == "test" {
			return true
		}
		if sub == "run" && i+1 < len(args) && strings.ToLower(args[i+1]) == "test" {
			return true
		}
		return false
	case "npx", "pnpx", "bunx":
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
		if i >= len(args) {
			return false
		}
		runner := strings.ToLower(filepath.Base(args[i]))
		return runner == "jest" || runner == "vitest" || runner == "mocha" || runner == "pytest"
	case "bundle":
		return len(args) >= 2 && strings.ToLower(args[0]) == "exec" && strings.ToLower(filepath.Base(args[1])) == "rspec"
	case "mvn", "mvnw":
		for i := 0; i < len(args); i++ {
			a := args[i]
			if a == "-f" || a == "--file" || a == "-pl" || a == "--projects" || a == "-P" || a == "--activate-profiles" || a == "-s" || a == "--settings" {
				i++
				continue
			}
			if strings.HasPrefix(a, "-") {
				continue
			}
			al := strings.ToLower(a)
			if al == "test" || al == "verify" {
				return true
			}
		}
		return false
	case "gradle", "gradlew":
		for i := 0; i < len(args); i++ {
			a := args[i]
			if a == "-p" || a == "--project-dir" || a == "-b" || a == "--build-file" || a == "-c" || a == "--settings-file" {
				i++
				continue
			}
			if strings.HasPrefix(a, "-") {
				continue
			}
			if strings.ToLower(a) == "test" {
				return true
			}
		}
		return false
	case "dotnet", "mix":
		return len(args) >= 1 && strings.ToLower(args[0]) == "test"
	case "make":
		for i := 0; i < len(args); i++ {
			a := args[i]
			if a == "-C" || a == "-f" || a == "-I" || a == "-o" || a == "-W" {
				i++
				continue
			}
			if strings.HasPrefix(a, "-") || envAssignRe.MatchString(a) {
				continue
			}
			if strings.ToLower(a) == "test" {
				return true
			}
		}
		return false
	}

	if pythonBinRe.MatchString(bin) {
		for i := 0; i < len(args); i++ {
			a := args[i]
			if a == "-m" {
				if i+1 < len(args) {
					mod := strings.ToLower(args[i+1])
					return mod == "pytest" || mod == "unittest"
				}
				return false
			}
			if a == "-c" || !strings.HasPrefix(a, "-") {
				return false
			}
			if a == "-W" || a == "-X" {
				i++
			}
		}
	}

	return false
}
