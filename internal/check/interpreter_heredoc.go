package check

import (
	"path/filepath"
	"regexp"
	"strings"
)

const interpreterHeredocReason = "possible test run (interpreter heredoc)"

type interpreterHeredoc struct {
	lang string
	body string
}

func stdinInterpreter(argv []string) string {
	if len(argv) == 0 {
		return ""
	}
	bin := strings.ToLower(filepath.Base(argv[0]))
	lang := ""
	switch {
	case pythonBinRe.MatchString(bin):
		lang = "python"
	case bin == "bash" || bin == "sh" || bin == "zsh":
		lang = "shell"
	case bin == "node" || bin == "ruby" || bin == "perl":
		lang = bin
	default:
		return ""
	}
	for i := 1; i < len(argv); i++ {
		a := argv[i]
		if a == "-" {
			return lang
		}
		if a == "--" {
			if i+1 >= len(argv) || argv[i+1] == "-" {
				return lang
			}
			return ""
		}
		if !strings.HasPrefix(a, "-") && !(lang == "shell" && strings.HasPrefix(a, "+")) {
			return ""
		}
		switch a {
		case "--help", "-h", "--version":
			return ""
		}
		switch lang {
		case "python":
			if strings.HasPrefix(a, "-c") || strings.HasPrefix(a, "-m") || a == "-V" {
				return ""
			}
			if a == "-W" || a == "-X" || a == "--check-hash-based-pycs" {
				i++
			}
		case "shell":
			if a == "-o" || a == "+o" || a == "-O" || a == "+O" || a == "--rcfile" || a == "--init-file" {
				i++
				continue
			}
			if strings.HasPrefix(a, "--") {
				continue
			}
			opts := a[1:]
			if strings.Contains(opts, "c") || (a[0] == '-' && strings.Contains(opts, "n")) {
				return ""
			}
			if strings.HasSuffix(opts, "o") || strings.HasSuffix(opts, "O") {
				i++
			}
			if a[0] == '-' && strings.Contains(opts, "s") {
				return lang
			}
		case "node":
			switch a {
			case "-e", "--eval", "-p", "--print", "-pe", "-c", "--check", "-v":
				return ""
			case "-r", "--require", "--import", "--loader", "--experimental-loader", "-C", "--conditions", "--input-type":
				i++
			}
			if strings.HasPrefix(a, "--eval=") || strings.HasPrefix(a, "--print=") {
				return ""
			}
		case "ruby", "perl":
			if strings.HasPrefix(a, "-e") || (lang == "perl" && strings.HasPrefix(a, "-E")) || a == "-c" {
				return ""
			}
			if lang == "perl" && (a == "-ne" || a == "-pe" || a == "-lane") {
				return ""
			}
			if a == "-I" || a == "-r" || a == "-C" || (lang == "ruby" && (a == "-E" || a == "-F")) {
				i++
			}
		}
	}
	return lang
}

// heredocLineInterpreters maps each heredoc on an opening line to the
// interpreter receiving it on stdin.
func heredocLineInterpreters(line string) []string {
	type segment struct {
		cmd   simpleCmd
		ids   []int
		piped bool
	}
	toks := tokenizeShell(line)
	var segs []segment
	var cur segment
	count := 0
	flush := func(piped bool) {
		if len(cur.cmd.argv) > 0 || len(cur.ids) > 0 {
			cur.piped = piped
			segs = append(segs, cur)
		}
		cur = segment{}
	}
	for i := 0; i < len(toks); i++ {
		t := toks[i]
		switch t.kind {
		case tokWord:
			cur.cmd.argv = append(cur.cmd.argv, t.val)
			cur.cmd.tokens = append(cur.cmd.tokens, t)
		case tokRedir:
			op := strings.TrimLeft(t.val, "0123456789")
			if op == "<<" || op == "<<-" {
				fd := t.val[:len(t.val)-len(op)]
				if fd == "" || fd == "0" {
					cur.ids = append(cur.ids, count)
				}
				count++
			}
			if redirTakesArg(t.val) && i+1 < len(toks) && toks[i+1].kind == tokWord {
				i++
			}
		case tokPipe:
			flush(true)
		default:
			flush(false)
		}
	}
	flush(false)
	out := make([]string, count)
	for i, s := range segs {
		argv := effectiveCommand(s.cmd)
		for _, id := range s.ids {
			lang := stdinInterpreter(argv)
			if len(argv) > 0 && s.piped && filepath.Base(argv[0]) == "cat" &&
				(len(argv) == 1 || (len(argv) == 2 && argv[1] == "-")) && i+1 < len(segs) {
				lang = stdinInterpreter(effectiveCommand(segs[i+1].cmd))
			}
			out[id] = lang
		}
	}
	return out
}

var (
	pythonExecRe   = regexp.MustCompile("\\b(?:subprocess\\.(?:run|call|check_call|check_output|Popen)|os\\.(?:system|popen))\\s*\\(")
	pythonFromRe   = regexp.MustCompile("(?m)^\\s*from\\s+(subprocess|os)\\s+import\\s+([^\\n;#]+)")
	pythonAsRe     = regexp.MustCompile("(?m)^\\s*import\\s+(subprocess|os)\\s+as\\s+([A-Za-z_]\\w*)")
	nodeExecRe     = regexp.MustCompile("\\b(?:exec|execSync|execFile|execFileSync|spawn|spawnSync)\\s*\\(")
	rubyExecRe     = regexp.MustCompile("\\b(?:system|exec|spawn)\\b\\s*")
	percentExecRe  = regexp.MustCompile("(?:%x|\\bqx)\\s*([{\\[(</|!])")
	identifierRe   = regexp.MustCompile("^[$@]?[A-Za-z_][\\w]*$")
	keywordArgRe   = regexp.MustCompile("^([A-Za-z_]\\w*)\\s*=(?:[^=]|$)")
	percentWordsRe = regexp.MustCompile("^%[qwQW][\\[({<](.*)")
)

func readProgramString(s string, i int) (int, string) {
	q := s[i]
	delim := string(q)
	if (q == '\'' || q == '"') && strings.HasPrefix(s[i:], strings.Repeat(delim, 3)) {
		delim = strings.Repeat(delim, 3)
	}
	start := i + len(delim)
	for j := start; j < len(s); j++ {
		if s[j] == '\\' && j+1 < len(s) {
			j++
			continue
		}
		if strings.HasPrefix(s[j:], delim) {
			return j + len(delim), s[start:j]
		}
	}
	return len(s), s[start:]
}

// interpreterCodeMask marks positions outside strings and comments.
func interpreterCodeMask(body, lang string) ([]bool, []string) {
	mask := make([]bool, len(body))
	var ticks []string
	for i := 0; i < len(body); {
		c := body[i]
		if c == '\'' || c == '"' || c == 96 {
			end, value := readProgramString(body, i)
			if c == 96 && (lang == "ruby" || lang == "perl") {
				ticks = append(ticks, value)
			}
			i = end
			continue
		}
		if (lang != "node" && c == '#') || (lang == "node" && strings.HasPrefix(body[i:], "//")) {
			for i < len(body) && body[i] != '\n' {
				i++
			}
			continue
		}
		if lang == "node" && strings.HasPrefix(body[i:], "/*") {
			end := strings.Index(body[i+2:], "*/")
			if end < 0 {
				break
			}
			i += end + 4
			continue
		}
		mask[i] = true
		i++
	}
	return mask, ticks
}

func codeAt(mask []bool, i int) bool {
	return i >= 0 && i < len(mask) && mask[i]
}

func interpreterHeredocRunsTests(d interpreterHeredoc) bool {
	body := d.body
	if d.lang == "shell" {
		stripped, _ := extractHeredocs(body)
		for _, line := range strings.Split(stripped, "\n") {
			if heredocCommandRunsTests(line, 0) {
				return true
			}
		}
		return false
	}
	mask, ticks := interpreterCodeMask(body, d.lang)
	for _, t := range ticks {
		if heredocCommandRunsTests(t, 0) {
			return true
		}
	}

	found := false
	call := func(open int) {
		end := matchingProgramClose(body, open)
		command := programArgsCommand(body, splitProgramArgs(body[open+1:end]), d.lang)
		if command != "" && heredocCommandRunsTests(command, 0) {
			found = true
		}
	}
	check := func(re *regexp.Regexp) {
		for _, loc := range re.FindAllStringIndex(body, -1) {
			if codeAt(mask, loc[0]) {
				call(loc[1] - 1)
			}
		}
	}

	switch d.lang {
	case "python":
		check(pythonExecRe)
		for _, m := range pythonFromRe.FindAllStringSubmatchIndex(body, -1) {
			start := m[0]
			for start < len(body) && (body[start] == ' ' || body[start] == '\t') {
				start++
			}
			if !codeAt(mask, start) {
				continue
			}
			module := body[m[2]:m[3]]
			for _, part := range strings.Split(strings.Trim(body[m[4]:m[5]], " ()"), ",") {
				f := strings.Fields(part)
				if len(f) == 0 {
					continue
				}
				name := f[0]
				allowed := module == "subprocess" && (name == "run" || name == "call" || name == "check_call" || name == "check_output" || name == "Popen") ||
					module == "os" && (name == "system" || name == "popen")
				if allowed {
					local := name
					if len(f) == 3 && f[1] == "as" {
						local = f[2]
					}
					re := regexp.MustCompile("\\b" + regexp.QuoteMeta(local) + "\\s*\\(")
					for _, loc := range re.FindAllStringIndex(body, -1) {
						if codeAt(mask, loc[0]) && (loc[0] == 0 || body[loc[0]-1] != '.') {
							call(loc[1] - 1)
						}
					}
				}
			}
		}
		for _, m := range pythonAsRe.FindAllStringSubmatchIndex(body, -1) {
			if !codeAt(mask, m[2]) {
				continue
			}
			module, alias := body[m[2]:m[3]], body[m[4]:m[5]]
			funcs := "run|call|check_call|check_output|Popen"
			if module == "os" {
				funcs = "system|popen"
			}
			check(regexp.MustCompile("\\b" + regexp.QuoteMeta(alias) + "\\.(?:" + funcs + ")\\s*\\("))
		}
	case "node":
		for _, loc := range nodeExecRe.FindAllStringIndex(body, -1) {
			if !codeAt(mask, loc[0]) {
				continue
			}
			before := strings.TrimRight(body[:loc[0]], " \t")
			if strings.HasSuffix(before, ".") {
				recv := strings.TrimSpace(strings.TrimSuffix(before, "."))
				j := len(recv)
				for j > 0 && isIdentByte(recv[j-1]) {
					j--
				}
				name := recv[j:]
				allowed := name == "child_process" || name == "childProcess" || name == "cp" || requireChildRe.MatchString(recv)
				if !allowed && name != "" {
					for _, line := range strings.Split(body, "\n") {
						if strings.Contains(line, "child_process") && containsIdentifier(line, name) {
							alias := strings.Contains(line, name+" =") || strings.Contains(line, name+"=") ||
								strings.Contains(line, name+" from") || strings.Contains(line, "* as "+name)
							if alias && !strings.Contains(line, "{") {
								allowed = true
							}
						}
					}
				}
				if !allowed {
					continue
				}
			}
			call(loc[1] - 1)
		}
		for _, m := range destructuredChildRe.FindAllStringSubmatch(body, -1) {
			entries := m[1]
			if entries == "" {
				entries = m[2]
			}
			for _, part := range strings.Split(entries, ",") {
				f := strings.FieldsFunc(part, func(r rune) bool { return r == ':' })
				var original, alias string
				as := strings.Fields(part)
				if len(f) == 2 {
					original, alias = strings.TrimSpace(f[0]), strings.TrimSpace(f[1])
				} else if len(as) == 3 && as[1] == "as" {
					original, alias = as[0], as[2]
				}
				if alias != "" && identifierRe.MatchString(alias) && nodeExecName(original) {
					check(regexp.MustCompile("\\b" + regexp.QuoteMeta(alias) + "\\s*\\("))
				}
			}
		}
	case "ruby", "perl":
		for _, loc := range rubyExecRe.FindAllStringIndex(body, -1) {
			if !codeAt(mask, loc[0]) || (loc[0] > 0 && (body[loc[0]-1] == '.' || body[loc[0]-1] == ':' && loc[0] < 2)) {
				continue
			}
			j := loc[1]
			if j >= len(body) {
				continue
			}
			if body[j] == '(' {
				call(j)
				continue
			}
			if body[j] == '\'' || body[j] == '"' || body[j] == '%' || body[j] == '[' || body[j] == 96 {
				end := j
				for end < len(body) && body[end] != '\n' && body[end] != ';' {
					end++
				}
				command := programArgsCommand(body, splitProgramArgs(body[j:end]), d.lang)
				if heredocCommandRunsTests(command, 0) {
					found = true
				}
			}
		}
		for _, loc := range percentExecRe.FindAllStringIndex(body, -1) {
			if !codeAt(mask, loc[0]) {
				continue
			}
			cl := body[loc[1]-1]
			switch cl {
			case '{':
				cl = '}'
			case '[':
				cl = ']'
			case '(':
				cl = ')'
			case '<':
				cl = '>'
			}
			if end := strings.IndexByte(body[loc[1]:], cl); end >= 0 {
				if heredocCommandRunsTests(body[loc[1]:loc[1]+end], 0) {
					found = true
				}
			}
		}
	}
	return found
}

var (
	requireChildRe      = regexp.MustCompile("(?:require|import)\\s*\\(\\s*['\"](?:node:)?child_process['\"]\\s*\\)\\s*$")
	destructuredChildRe = regexp.MustCompile("(?:\\{([^}]*)\\}\\s*=\\s*(?:await\\s+)?(?:require|import)\\s*\\(\\s*['\"](?:node:)?child_process['\"]|\\{([^}]*)\\}\\s*from\\s*['\"](?:node:)?child_process['\"])")
)

func containsIdentifier(s, name string) bool {
	for i := 0; i+len(name) <= len(s); i++ {
		if s[i:i+len(name)] == name && (i == 0 || !isIdentByte(s[i-1])) &&
			(i+len(name) == len(s) || !isIdentByte(s[i+len(name)])) {
			return true
		}
	}
	return false
}

func isIdentByte(c byte) bool {
	return c == '_' || c == '$' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

func nodeExecName(s string) bool {
	switch s {
	case "exec", "execSync", "execFile", "execFileSync", "spawn", "spawnSync":
		return true
	}
	return false
}

func matchingProgramClose(s string, open int) int {
	depth := 0
	for i := open; i < len(s); i++ {
		switch s[i] {
		case '\'', '"', 96:
			end, _ := readProgramString(s, i)
			i = end - 1
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return len(s)
}

func splitProgramArgs(s string) []string {
	var out []string
	depth, start := 0, 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\'', '"', 96:
			end, _ := readProgramString(s, i)
			i = end - 1
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case ',':
			if depth == 0 {
				out = append(out, strings.TrimSpace(s[start:i]))
				start = i + 1
			}
		}
	}
	return append(out, strings.TrimSpace(s[start:]))
}

func programExpressionWords(expr string) []string {
	expr = strings.TrimSpace(expr)
	if m := percentWordsRe.FindStringSubmatch(expr); m != nil {
		return strings.Fields(strings.TrimRight(m[1], "])}>"))
	}
	var words []string
	for i := 0; i < len(expr); {
		if expr[i] == '\'' || expr[i] == '"' || expr[i] == 96 {
			end, value := readProgramString(expr, i)
			words = append(words, value)
			i = end
		} else if strings.HasPrefix(expr[i:], "sys.executable") {
			words = append(words, "python")
			i += len("sys.executable")
		} else if strings.HasPrefix(expr[i:], "process.execPath") {
			words = append(words, "node")
			i += len("process.execPath")
		} else {
			i++
		}
	}
	return words
}

func resolveProgramVariable(body, expr string) string {
	expr = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(expr), "*"))
	if !identifierRe.MatchString(expr) {
		return expr
	}
	assign := regexp.MustCompile("(?m)(?:^|[;\\s])" + regexp.QuoteMeta(expr) + "\\s*=\\s*([^=\\n][^\\n;]*)")
	for _, m := range assign.FindAllStringSubmatch(body, -1) {
		v := strings.TrimSpace(m[1])
		if len(programExpressionWords(v)) > 0 {
			expr = v
		}
	}
	return expr
}

func programArgsCommand(body string, args []string, lang string) string {
	if len(args) == 0 {
		return ""
	}
	var selected []string
	switch lang {
	case "python":
		for i, a := range args {
			if m := keywordArgRe.FindStringSubmatch(a); m != nil {
				if m[1] == "args" || m[1] == "cmd" || m[1] == "command" {
					selected = []string{strings.TrimSpace(a[strings.IndexByte(a, '=')+1:])}
				}
			} else if i == 0 {
				selected = []string{a}
			}
		}
	case "node":
		selected = append(selected, args[0])
		if len(args) > 1 {
			second := resolveProgramVariable(body, args[1])
			if strings.HasPrefix(second, "[") {
				selected = append(selected, second)
			}
		}
	default:
		for _, a := range args {
			if strings.HasPrefix(a, "{") || strings.Contains(a, "=>") {
				continue
			}
			selected = append(selected, a)
		}
	}
	var words []string
	for _, a := range selected {
		words = append(words, programExpressionWords(resolveProgramVariable(body, a))...)
	}
	if len(words) == 0 {
		return ""
	}
	if len(words) == 1 {
		return words[0]
	}
	quoted := make([]string, len(words))
	for i, w := range words {
		quoted[i] = "'" + strings.ReplaceAll(w, "'", "'\\''") + "'"
	}
	return strings.Join(quoted, " ")
}

func heredocCommandRunsTests(command string, depth int) bool {
	if depth > maxShellRecurseDepth {
		return false
	}
	stripped, _ := extractHeredocs(command)
	for _, item := range parsePipelines(tokenizeShell(stripped)) {
		for _, sc := range item.cmds {
			argv := effectiveCommand(sc)
			if len(argv) == 0 {
				continue
			}
			if script, ok := extractShellDashC(argv); ok {
				if heredocCommandRunsTests(script, depth+1) {
					return true
				}
				continue
			}
			if isNonRunFlag(argv[1:]) {
				continue
			}
			if isTestCommand(argv) {
				return true
			}
			bin := strings.ToLower(filepath.Base(argv[0]))
			if bin == "source" || bin == "." {
				if len(argv) > 1 && isHeredocTestScript(argv[1]) {
					return true
				}
				continue
			}
			if isMentionWords(argv) {
				continue
			}
			if ok, _ := isPossibleTestCommand(argv); ok {
				return true
			}
			if isHeredocTestScript(argv[0]) {
				return true
			}
			if broadRunnerMention(strings.Join(argv, " ")) {
				return true
			}
		}
	}
	return false
}

func isHeredocTestScript(s string) bool {
	return !strings.HasPrefix(s, "-") && strings.Contains(s, "/") && testScriptRe.MatchString(filepath.Base(s))
}
