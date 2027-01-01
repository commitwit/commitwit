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
	kind       shellTokKind
	val        string
	quoted     bool
	assignment bool // leading NAME=, where both the name and = are unquoted
}

type simpleCmd struct {
	argv   []string
	tokens []shellTok // original tokenizer metadata, aligned with argv
}

type pipelineItem struct {
	cmds       []simpleCmd
	followedBy shellTokKind
	hasNext    bool
}

var (
	envAssignRe     = regexp.MustCompile("^[A-Za-z_][A-Za-z0-9_]*=")
	pythonBinRe     = regexp.MustCompile("^python([0-9]+(\\.[0-9]+)*)?$")
	testScriptRe    = regexp.MustCompile("(?i)(?:^|[_-])tests?(?:[_-]|\\.|$)")
	dynamicTestHint = regexp.MustCompile("(?i)\\b(?:pytest|py\\.test|unittest|jest|vitest|mocha|rspec|phpunit|tox|gradlew|gradle|ctest|go\\s+test|cargo\\s+test|npm\\s+(?:run\\s+)?test|pnpm\\s+(?:exec\\s+|run\\s+)?test|yarn\\s+(?:run\\s+)?test|swift\\s+test|deno\\s+test|manage\\.py\\s+test|test[_-]?cmd|run[_-]?tests?)\\b")
)

type pendingHeredoc struct {
	lang      string
	delim     string
	stripTabs bool
	isShell   bool
	piped     bool
	masked    bool
	reason    string
	lines     []string
}

type shellHeredoc struct {
	body   string
	piped  bool
	masked bool
	reason string
}

// isShellInterpreter reports whether bin (basename, lowercased) is a POSIX-like shell.
func isShellInterpreter(bin string) bool {
	switch bin {
	case "bash", "sh", "zsh", "dash", "ksh":
		return true
	}
	return false
}

// lineShellHeredocInfo inspects a single command line that introduces a heredoc
// and reports whether a shell interpreter on that line is receiving the heredoc
// (e.g. "bash <<EOF", "docker compose exec app sh <<EOF | tail -5"), rather than
// a file writer like "cat <<EOF > run.sh" or "tee run.sh <<EOF".
func lineShellHeredocInfo(line string) (isShell, piped, masked bool, reason string) {
	toks := tokenizeShell(line)
	items := parsePipelines(toks)
	for _, item := range items {
		for stageIdx, sc := range item.cmds {
			argv := effectiveCommand(sc)
			if len(argv) == 0 {
				continue
			}
			bin := strings.ToLower(filepath.Base(argv[0]))
			if !isShellInterpreter(bin) {
				continue
			}
			// If -c is passed, the script comes from -c, not stdin heredoc.
			if _, hasC := extractShellDashC(argv); hasC {
				continue
			}
			isShell = true
			if len(item.cmds) > 1 && stageIdx < len(item.cmds)-1 {
				piped = true
				masked = true
				reason = "piped run, status not readable from output"
			}
			switch item.followedBy {
			case tokOr:
				masked = true
				if reason == "" {
					reason = "masked exit status (||)"
				}
			case tokSemi:
				if item.hasNext {
					masked = true
					if reason == "" {
						reason = "masked exit status (;)"
					}
				}
			case tokAmp:
				masked = true
				if reason == "" {
					reason = "masked exit status (backgrounded)"
				}
			}
			return isShell, piped, masked, reason
		}
	}
	return false, false, false, ""
}

// extractHeredocs removes heredoc bodies and closing delimiter lines from a
// shell command so text inside a heredoc written to a file (e.g.
// "cat <<EOF\npytest\nEOF") is never mistaken for an executed command. Heredocs
// fed directly to a shell interpreter (e.g. "bash <<EOF\npytest\nEOF") are
// returned separately so they can be recursively analyzed as shell scripts.
func extractHeredocs(cmd string) (string, []shellHeredoc) {
	stripped, docs, _ := extractHeredocsWithInterpreters(cmd, false)
	return stripped, docs
}

func extractHeredocsWithInterpreters(cmd string, collect bool) (string, []shellHeredoc, []interpreterHeredoc) {
	lines := strings.Split(cmd, "\n")
	var out []string
	var pending []pendingHeredoc
	var shellDocs []shellHeredoc
	var interpreterDocs []interpreterHeredoc

	for _, rawLine := range lines {
		line := strings.TrimSuffix(rawLine, "\r")
		if len(pending) > 0 {
			check := line
			if pending[0].stripTabs {
				check = strings.TrimLeft(check, "\t")
			}
			if check == pending[0].delim {
				if pending[0].lang != "" {
					interpreterDocs = append(interpreterDocs, interpreterHeredoc{
						lang: pending[0].lang,
						body: strings.Join(pending[0].lines, "\n"),
					})
				}
				if pending[0].isShell {
					shellDocs = append(shellDocs, shellHeredoc{
						body:   strings.Join(pending[0].lines, "\n"),
						piped:  pending[0].piped,
						masked: pending[0].masked,
						reason: pending[0].reason,
					})
				}
				pending = pending[1:]
			} else if pending[0].isShell || pending[0].lang != "" {
				pending[0].lines = append(pending[0].lines, line)
			}
			continue
		}

		// Scan this command line for unquoted << delimiters.
		inSingle := false
		inDouble := false
		atWordStart := true
		added := 0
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
					isShell, piped, masked, reason := lineShellHeredocInfo(line)
					lang := ""
					if collect {
						langs := heredocLineInterpreters(line)
						if added < len(langs) {
							lang = langs[added]
						}
					}
					pending = append(pending, pendingHeredoc{
						lang:      lang,
						delim:     delim.String(),
						stripTabs: stripTabs,
						isShell:   isShell && added == 0,
						piped:     piped,
						masked:    masked,
						reason:    reason,
					})
					added++
				}
				i = j - 1
				atWordStart = false
				continue
			}
			atWordStart = (c == ' ' || c == '\t' || c == ';' || c == '&' || c == '|' || c == '(' || c == ')')
		}

		out = append(out, line)
	}
	return strings.Join(out, "\n"), shellDocs, interpreterDocs
}

func stripHeredocs(cmd string) string {
	s, _ := extractHeredocs(cmd)
	return s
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
		assignment := false
		seenEquals := false
		start := i
		for i < n {
			ch := cmd[i]
			if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' || ch == ';' || ch == '&' || ch == '|' || ch == '(' || ch == ')' {
				break
			}
			if ch == '>' || ch == '<' {
				prefix := cmd[start:i]
				if !quoted && len(prefix) > 0 && isAllDigits(prefix) {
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
					if cmd[i] == '\\' && i+1 < n && cmd[i+1] == '\n' {
						// Line continuation inside double quotes.
						i += 2
						continue
					}
					if cmd[i] == '\\' && i+1 < n {
						next := cmd[i+1]
						if next == '"' || next == '\\' || next == '$' || next == 96 {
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
				if cmd[i+1] == '\n' {
					// Line continuation: backslash-newline is removed entirely.
					i += 2
					if sb.Len() == 0 && !quoted {
						// Nothing accumulated yet: the continuation joins lines.
					}
					continue
				}
				quoted = true
				i++
				sb.WriteByte(cmd[i])
				i++
				continue
			}
			if ch == '=' && !seenEquals {
				seenEquals = true
				// Only the name and its '=' must be unquoted. The value may mix
				// plain text, single quotes, double quotes and escaped characters.
				assignment = !quoted && envAssignRe.MatchString(sb.String()+"=")
			}
			sb.WriteByte(ch)
			i++
		}
		if sb.Len() == 0 && !quoted {
			// A bare backslash-newline produced no word.
			continue
		}
		toks = append(toks, shellTok{kind: tokWord, val: sb.String(), quoted: quoted, assignment: assignment})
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
				if isEnvAssignment(t) || (!t.quoted && t.val == "!") {
					continue
				}
				// A command prefix (assignments, "!") may follow a reserved word
				// that starts a compound command, e.g. "{ A='x' pytest; }".
				startsGroup := !t.quoted && (t.val == "{" || t.val == "then" || t.val == "else" ||
					t.val == "elif" || t.val == "if" || t.val == "do" || t.val == "while" || t.val == "until")
				if !startsGroup {
					inArgs = true
				}
			}
			curCmd.argv = append(curCmd.argv, t.val)
			curCmd.tokens = append(curCmd.tokens, t)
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
	isTest         bool
	piped          bool
	masked         bool
	maskedReason   string
	possibleOnly   bool
	possibleReason string
}

const maxShellRecurseDepth = 8

// analyzeShellCommand parses a Bash command, ignoring non-shell heredoc bodies
// and comments, to determine whether it invokes a test runner (directly, via a
// wrapper such as bash -c / docker exec / noglob / shell heredoc, or as a
// possible unrecognised test runner) and whether its exit status is masked.
func analyzeShellCommand(cmd string) shellAnalysis {
	return analyzeShellCommandDepth(cmd, 0)
}

func analyzeShellCommandDepth(cmd string, depth int) shellAnalysis {
	if depth > maxShellRecurseDepth {
		// Nested deeper than the cap: if the remaining text names a test runner,
		// record an unknown-status run rather than dropping it (never "no run").
		if v010TestCmd.MatchString(cmd) || dynamicTestHint.MatchString(cmd) || parsedRunnerHint(cmd, 0) {
			return shellAnalysis{isTest: true, possibleOnly: true, possibleReason: "possible test run (shell wrapper nested deeper than 8)"}
		}
		return shellAnalysis{}
	}
	stripped, shellDocs, interpreterDocs := extractHeredocsWithInterpreters(cmd, true)
	toks := tokenizeShell(stripped)
	items := parsePipelines(toks)

	var res shellAnalysis
	pipefailSet := false
	errexitSet := false

	applyOuterMask := func(item pipelineItem, stageIdx int, target *shellAnalysis) {
		if len(item.cmds) > 1 && stageIdx < len(item.cmds)-1 {
			target.piped = true
			if !pipefailSet {
				target.masked = true
				target.maskedReason = "piped run, status not readable from output"
			}
		}
		switch item.followedBy {
		case tokOr:
			target.masked = true
			if target.maskedReason == "" {
				target.maskedReason = "masked exit status (||)"
			}
		case tokSemi:
			if item.hasNext {
				target.masked = true
				if target.maskedReason == "" {
					target.maskedReason = "masked exit status (;)"
				}
			}
		case tokNewline:
			if item.hasNext && !errexitSet {
				target.masked = true
				if target.maskedReason == "" {
					target.maskedReason = "masked exit status (subsequent command)"
				}
			}
		case tokAmp:
			target.masked = true
			if target.maskedReason == "" {
				target.maskedReason = "masked exit status (backgrounded)"
			}
		}
	}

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

			unwrapped := effectiveCommand(sc)
			if len(unwrapped) == 0 {
				continue
			}

			// Recursively parse bash -c / sh -c / zsh -c.
			if script, ok := extractShellDashC(unwrapped); ok {
				sub := analyzeShellCommandDepth(script, depth+1)
				if sub.isTest {
					wasTest := res.isTest
					res.isTest = true
					if !sub.possibleOnly {
						res.possibleOnly = false
						res.possibleReason = ""
					} else if !wasTest {
						res.possibleOnly = true
						res.possibleReason = sub.possibleReason
					}
					if sub.piped {
						res.piped = true
					}
					if sub.masked {
						res.masked = true
						if res.maskedReason == "" {
							res.maskedReason = sub.maskedReason
						}
					}
					applyOuterMask(item, stageIdx, &res)
				} else if looksLikeDynamicTestScript(script) {
					if !res.isTest {
						res.isTest = true
						res.possibleOnly = true
						res.possibleReason = "possible test run (dynamic shell wrapper)"
					}
					applyOuterMask(item, stageIdx, &res)
				}
				continue
			}

			if isTestCommand(unwrapped) {
				res.isTest = true
				res.possibleOnly = false
				res.possibleReason = ""
				applyOuterMask(item, stageIdx, &res)
				continue
			}

			if ok, reason := isPossibleTestCommand(unwrapped); ok {
				if !res.isTest {
					res.isTest = true
					res.possibleOnly = true
					res.possibleReason = reason
				}
				applyOuterMask(item, stageIdx, &res)
			}
		}
	}

	// Analyze any heredocs fed directly to a shell interpreter.
	for _, doc := range shellDocs {
		sub := analyzeShellCommandDepth(doc.body, depth+1)
		if !sub.isTest {
			continue
		}
		wasTest := res.isTest
		res.isTest = true
		if !sub.possibleOnly {
			res.possibleOnly = false
			res.possibleReason = ""
		} else if !wasTest {
			res.possibleOnly = true
			res.possibleReason = sub.possibleReason
		}
		if sub.piped || doc.piped {
			res.piped = true
		}
		if sub.masked {
			res.masked = true
			if res.maskedReason == "" {
				res.maskedReason = sub.maskedReason
			}
		}
		if doc.masked && !pipefailSet {
			res.masked = true
			if res.maskedReason == "" {
				res.maskedReason = doc.reason
			}
		}
	}

	// Preserve existing recognised runs. Other interpreter heredocs are
	// possible runs only when their body executes a test runner or script.
	if !res.isTest {
		for _, doc := range interpreterDocs {
			if interpreterHeredocRunsTests(doc) {
				res = shellAnalysis{isTest: true, possibleOnly: true, possibleReason: interpreterHeredocReason}
				break
			}
		}
	}

	return res
}

func extractShellDashC(argv []string) (string, bool) {
	if len(argv) < 3 {
		return "", false
	}
	bin := strings.ToLower(filepath.Base(argv[0]))
	if !isShellInterpreter(bin) {
		return "", false
	}
	for i := 1; i < len(argv); i++ {
		a := argv[i]
		if a == "--" {
			return "", false
		}
		if a == "-o" || a == "+o" || ((strings.HasPrefix(a, "-") || strings.HasPrefix(a, "+")) && !strings.HasPrefix(a, "--") && strings.Contains(a[1:], "o")) {
			i++
			continue
		}
		if a == "-c" || (strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.Contains(a[1:], "c")) {
			if i+1 < len(argv) {
				return argv[i+1], true
			}
			return "", false
		}
		if !strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "+") {
			return "", false
		}
	}
	return "", false
}

func looksLikeDynamicTestScript(script string) bool {
	if !strings.Contains(script, "$") && !strings.ContainsRune(script, 96) {
		return false
	}
	// Variable expansion within mention arguments does not execute a runner.
	// Backticks are not split by the tokenizer, so keep those conservative.
	if !strings.ContainsRune(script, 96) && isClearRunnerMention(script) {
		return false
	}
	if dynamicTestHint.MatchString(script) {
		return true
	}
	// Inspect decoded shell words as well, after removing environment assignments.
	for _, item := range parsePipelines(tokenizeShell(script)) {
		for _, sc := range item.cmds {
			argv := effectiveCommand(sc)
			if len(argv) > 0 && dynamicTestHint.MatchString(strings.Join(argv, " ")) {
				return true
			}
		}
	}
	return false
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

// isNonRunFlag reports whether args contain an inspection/help/version/list
// flag that prevents the command from actually executing tests.
func isNonRunFlag(args []string) bool {
	for _, a := range args {
		switch a {
		case "--collect-only", "--co", "--version", "-V", "-h", "--help", "--list", "-list":
			return true
		}
		if strings.HasPrefix(a, "--collect-only=") || strings.HasPrefix(a, "--list=") || strings.HasPrefix(a, "-list=") {
			return true
		}
		switch strings.ToLower(a) {
		case "--listtests", "--list-tests", "--collectonly", "--dry-run", "--dryrun", "--showconfig":
			return true
		}
		for _, pre := range []string{"--listtests=", "--list-tests=", "--collectonly=", "--dry-run=", "--dryrun="} {
			if strings.HasPrefix(strings.ToLower(a), pre) {
				return true
			}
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
				if strings.HasPrefix(a, "-") || isUtilityAssignment(a) {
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
		case "time", "nohup", "exec", "noglob":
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
			for i < len(argv) && isUtilityAssignment(argv[i]) {
				i++
			}
			argv = argv[i:]
		case "docker":
			if inner, ok := unwrapDocker(argv[1:]); ok {
				argv = inner
			} else {
				return argv
			}
		case "docker-compose":
			if inner, ok := unwrapDockerCompose(argv[1:]); ok {
				argv = inner
			} else {
				return argv
			}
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

func unwrapDocker(args []string) ([]string, bool) {
	i := 0
	for i < len(args) && strings.HasPrefix(args[i], "-") {
		a := args[i]
		if a == "-H" || a == "--host" || a == "--context" || a == "--config" || a == "-l" || a == "--log-level" {
			i += 2
			continue
		}
		i++
	}
	if i >= len(args) {
		return nil, false
	}
	sub := strings.ToLower(args[i])
	if sub == "compose" {
		return unwrapDockerCompose(args[i+1:])
	}
	if sub != "exec" && sub != "run" {
		return nil, false
	}
	i++
	for i < len(args) && strings.HasPrefix(args[i], "-") {
		a := args[i]
		if strings.Contains(a, "=") && strings.HasPrefix(a, "--") {
			i++
			continue
		}
		if dockerValueFlags[a] {
			i += 2
			continue
		}
		i++
	}
	// Skip <container> (exec) or <image> (run).
	if i >= len(args) {
		return nil, false
	}
	i++
	if i >= len(args) {
		return nil, false
	}
	return args[i:], true
}

func unwrapDockerCompose(args []string) ([]string, bool) {
	i := 0
	for i < len(args) && strings.HasPrefix(args[i], "-") {
		a := args[i]
		if a == "-f" || a == "--file" || a == "-p" || a == "--project-name" || a == "--env-file" || a == "--profile" || a == "--project-directory" {
			i += 2
			continue
		}
		i++
	}
	if i >= len(args) || (strings.ToLower(args[i]) != "exec" && strings.ToLower(args[i]) != "run") {
		return nil, false
	}
	i++
	for i < len(args) && strings.HasPrefix(args[i], "-") {
		a := args[i]
		if strings.Contains(a, "=") && strings.HasPrefix(a, "--") {
			i++
			continue
		}
		if dockerValueFlags[a] || a == "--index" {
			i += 2
			continue
		}
		i++
	}
	// Skip <service>.
	if i >= len(args) {
		return nil, false
	}
	i++
	if i >= len(args) {
		return nil, false
	}
	return args[i:], true
}

func isKnownJSTestRunner(name string) bool {
	switch strings.ToLower(filepath.Base(name)) {
	case "jest", "vitest", "mocha", "pytest", "ava", "tap", "uvu":
		return true
	}
	return false
}

func isTestScriptName(name string) bool {
	nl := strings.ToLower(name)
	return nl == "test" || strings.HasPrefix(nl, "test:") || strings.HasPrefix(nl, "test-")
}

// isTestCommand reports whether argv directly invokes a known test runner.
func isTestCommand(argv []string) bool {
	argv = unwrapCommand(argv)
	if len(argv) == 0 {
		return false
	}
	bin := strings.ToLower(filepath.Base(argv[0]))
	args := argv[1:]
	if isNonRunFlag(args) {
		return false
	}

	switch bin {
	case "pytest", "py.test", "jest", "vitest", "mocha", "rspec", "phpunit", "tox":
		return true
	case "go", "swift", "deno", "dotnet", "mix":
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
			if args[i] == "--prefix" || args[i] == "-C" || args[i] == "--cwd" || args[i] == "--dir" ||
				args[i] == "--filter" || args[i] == "-F" || args[i] == "--filter-prod" ||
				args[i] == "--workspace" || args[i] == "-w" {
				i += 2
				continue
			}
			i++
		}
		if i >= len(args) {
			return false
		}
		sub := strings.ToLower(args[i])
		if bin == "yarn" && sub == "workspace" {
			// yarn workspace <pkg> <script>
			i += 2
			if i >= len(args) {
				return false
			}
			sub = strings.ToLower(args[i])
		}
		if sub == "test" || (sub == "t" && (bin == "npm" || bin == "pnpm")) {
			return true
		}
		if bin != "npm" && isTestScriptName(sub) {
			return true
		}
		if sub == "run" && i+1 < len(args) && isTestScriptName(args[i+1]) {
			return true
		}
		if sub == "exec" || (bin == "bun" && sub == "x") {
			j := i + 1
			for j < len(args) && strings.HasPrefix(args[j], "-") {
				if args[j] == "--" {
					j++
					break
				}
				j++
			}
			if j < len(args) {
				return isKnownJSTestRunner(args[j]) || isTestCommand(args[j:])
			}
			return false
		}
		if bin == "yarn" && isKnownJSTestRunner(sub) {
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
		return isKnownJSTestRunner(args[i])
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
			if strings.Contains(strings.ToLower(a), "test") {
				return true
			}
		}
		return false
	case "make":
		for i := 0; i < len(args); i++ {
			a := args[i]
			if a == "-C" || a == "-f" || a == "-I" || a == "-o" || a == "-W" {
				i++
				continue
			}
			if strings.HasPrefix(a, "-") || isUtilityAssignment(a) {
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
			if a == "-c" {
				return false
			}
			if a == "-W" || a == "-X" {
				i++
				continue
			}
			if strings.HasPrefix(a, "-") {
				continue
			}
			// python manage.py test
			if strings.ToLower(filepath.Base(a)) == "manage.py" && i+1 < len(args) && strings.ToLower(args[i+1]) == "test" {
				return true
			}
			return false
		}
	}

	return false
}

// isPossibleTestCommand catches plausible test invocations that cannot be
// confidently parsed as a recognised runner (such as eval, xargs, custom test
// scripts, or less common build/test wrappers). These become unknown-status
// runs rather than being silently dropped as "no run".
func isPossibleTestCommand(argv []string) (bool, string) {
	argv = unwrapCommand(argv)
	if len(argv) == 0 {
		return false, ""
	}
	rawBin := argv[0]
	bin := strings.ToLower(filepath.Base(rawBin))
	args := argv[1:]
	if isNonRunFlag(args) {
		return false, ""
	}

	switch bin {
	case "eval":
		joined := strings.Join(args, " ")
		if dynamicTestHint.MatchString(joined) || parsedEvalHint(joined) {
			return true, "possible test run (eval wrapper)"
		}
		return false, ""
	case "xargs":
		i := 0
		for i < len(args) && strings.HasPrefix(args[i], "-") {
			a := args[i]
			if a == "-I" || a == "-n" || a == "-P" || a == "-L" || a == "-d" || a == "-s" || a == "-E" {
				i += 2
				continue
			}
			i++
		}
		if i < len(args) {
			if isTestCommand(args[i:]) {
				return true, "possible test run (xargs wrapper)"
			}
			if ok, _ := isPossibleTestCommand(args[i:]); ok {
				return true, "possible test run (xargs wrapper)"
			}
		}
		return false, ""
	case "just", "task", "rake", "sbt", "bazel", "bazelisk", "flutter", "dart", "lein", "ctest":
		if bin == "ctest" {
			return true, "possible test run (unrecognised runner: ctest)"
		}
		if len(args) >= 1 && strings.Contains(strings.ToLower(args[0]), "test") {
			return true, "possible test run (unrecognised runner: " + bin + ")"
		}
		return false, ""
	case "make":
		for i := 0; i < len(args); i++ {
			a := args[i]
			if a == "-C" || a == "-f" || a == "-I" || a == "-o" || a == "-W" {
				i++
				continue
			}
			if strings.HasPrefix(a, "-") || isUtilityAssignment(a) {
				continue
			}
			al := strings.ToLower(a)
			if strings.Contains(al, "test") || al == "check" {
				return true, "possible test run (unrecognised make target)"
			}
		}
		return false, ""
	}

	// Shell running a test script file, e.g. "bash scripts/run_tests.sh".
	if isShellInterpreter(bin) {
		for i := 0; i < len(args); i++ {
			a := args[i]
			if a == "-o" || a == "+o" {
				i++
				continue
			}
			if strings.HasPrefix(a, "-") || strings.HasPrefix(a, "+") {
				continue
			}
			if testScriptRe.MatchString(filepath.Base(a)) {
				return true, "possible test run (test script)"
			}
			return false, ""
		}
		return false, ""
	}

	// python running a test script, e.g. "python run_tests.py".
	if pythonBinRe.MatchString(bin) {
		for i := 0; i < len(args); i++ {
			a := args[i]
			if a == "-m" || a == "-c" {
				return false, ""
			}
			if a == "-W" || a == "-X" {
				i++
				continue
			}
			if strings.HasPrefix(a, "-") {
				continue
			}
			if testScriptRe.MatchString(filepath.Base(a)) {
				return true, "possible test run (test script)"
			}
			return false, ""
		}
		return false, ""
	}

	// Direct execution of a test script, e.g. "./run_tests.sh", "scripts/test.sh".
	if strings.Contains(rawBin, "/") && testScriptRe.MatchString(bin) {
		return true, "possible test run (test script)"
	}

	if idx := nestedWrapperCommandIndex(argv); idx > 0 && idx < len(argv) {
		if ok, reason := isPossibleTestCommand(argv[idx:]); ok {
			return true, reason
		}
	}
	return false, ""
}

// shellGroupWords are reserved words and grouping tokens that can precede the
// command word of a segment, e.g. "{ pytest -q; }", "if x; then pytest; fi".
var shellGroupWords = map[string]bool{
	"{": true, "}": true, "if": true, "then": true, "else": true, "elif": true,
	"fi": true, "do": true, "done": true, "while": true, "until": true, "!": true,
}

// stripShellGroupWords removes leading grouping/reserved words and trailing
// "}" so the command word of the segment is examined for a test runner.
func stripShellGroupWords(argv []string) []string {
	for len(argv) > 0 && shellGroupWords[argv[0]] {
		argv = argv[1:]
	}
	for len(argv) > 0 && argv[len(argv)-1] == "}" {
		argv = argv[:len(argv)-1]
	}
	return argv
}

// v010TestCmd is the v0.1.0 runner regex, used for diagnostics (basis) and to
// decide whether text nested past the depth cap names a test runner.
var v010TestCmd = regexp.MustCompile(`(?i)(^|[\s;&|(/])(pytest|py\.test|python3? -m pytest|python3? -m unittest|go test|cargo test|npm (run )?test|pnpm (run )?test|yarn (run )?test|bun test|npx (jest|vitest|mocha)|jest|vitest|mocha|rspec|bundle exec rspec|mvn (test|verify)|gradlew? test|\./gradlew test|dotnet test|mix test|phpunit|make test)([\s;&|)]|$)`)

// RecognisedByV010 reports whether v0.1.0's runner regex matches cmd.
func RecognisedByV010(cmd string) bool {
	return v010TestCmd.MatchString(cmd)
}

// dockerValueFlags are docker / docker compose options that take a separate value.
var dockerValueFlags = map[string]bool{
	"-e": true, "--env": true, "--env-file": true, "-u": true, "--user": true,
	"-w": true, "--workdir": true, "--detach-keys": true, "-v": true, "--volume": true,
	"-p": true, "--publish": true, "--name": true, "--entrypoint": true, "--network": true,
	"--net": true, "-h": true, "--hostname": true, "--mount": true, "--platform": true,
	"-l": true, "--label": true, "--pull": true, "-m": true, "--memory": true,
	"--cpus": true, "--add-host": true, "-a": true, "--attach": true, "--cidfile": true,
	"--device": true, "--dns": true, "--expose": true, "--gpus": true, "--ipc": true,
	"--pid": true, "--restart": true, "--security-opt": true, "--shm-size": true,
	"--tmpfs": true, "--ulimit": true, "--volumes-from": true, "--link": true,
	"--log-driver": true, "--log-opt": true, "--stop-signal": true, "--stop-timeout": true,
	"--cap-add": true, "--cap-drop": true, "--sysctl": true, "--userns": true,
	"-f": true, "--file": true, "--project-name": true, "--profile": true,
	"--project-directory": true, "--index": true,
}
