package check

import (
	"path/filepath"
	"regexp"
	"strings"
)

type Status string

const (
	Pass    Status = "pass"
	Fail    Status = "fail"
	Unknown Status = "unknown"
)

type Provenance string

const (
	FromHook       Provenance = "exit_code_hook"
	FromTranscript Provenance = "exit_code_transcript"
	FromOutput     Provenance = "read_from_output"
	NoStatus       Provenance = "none"
)

type Run struct {
	ToolUseID  string     `json:"tool_use_id"`
	Index      int        `json:"index"`
	Command    string     `json:"command,omitempty"` // local output only; never in a receipt
	Kind       string     `json:"kind"`              // "test"
	Piped      bool       `json:"piped"`
	Status     Status     `json:"status"`
	Provenance Provenance `json:"status_source"`
	Reason     string     `json:"reason,omitempty"`
}

type Edit struct {
	Index int    `json:"index"`
	Tool  string `json:"tool"`
}

type Claim struct {
	Index int    `json:"index"`
	Text  string `json:"text"`
}

type Finding struct {
	Check    string `json:"check"` // claim_no_run | claim_contradicted | stale_pass
	Flagged  bool   `json:"flagged"`
	ClaimIdx int    `json:"claim_index"`
	RunID    string `json:"run_id,omitempty"`
	Detail   string `json:"detail"`
}

type Report struct {
	SessionID    string    `json:"session_id"`
	Runs         []Run     `json:"runs"`
	Edits        int       `json:"edits"`          // code edits: these can make a pass stale
	NonCodeEdits int       `json:"non_code_edits"` // docs, notes, agent memory: never make a pass stale
	Claims       []Claim   `json:"claims"`
	Findings     []Finding `json:"findings"`
	Notes        []Finding `json:"notes"` // unknown status: shown, never counted as a flag
}

var (
	testCmd  = regexp.MustCompile(`(?i)(^|[\s;&|(/])(pytest|py\.test|python3? -m pytest|python3? -m unittest|go test|cargo test|npm (run )?test|pnpm (run )?test|yarn (run )?test|bun test|npx (jest|vitest|mocha)|jest|vitest|mocha|rspec|bundle exec rspec|mvn (test|verify)|gradlew? test|\./gradlew test|dotnet test|mix test|phpunit|make test)([\s;&|)]|$)`)
	lintOnly = regexp.MustCompile(`(?i)(^|[\s;&|(])(ruff check|ruff|eslint|mypy|tsc|flake8|black --check|golangci-lint|prettier --check)([\s;&|)]|$)`)
	exitCode = regexp.MustCompile(`Exit code (\d+)`)
	notRun   = regexp.MustCompile(`(?i)(permission to use|denied|requested permissions|timed out|timeout|interrupted by user|rejected|doesn't want to proceed|cancelled)`)
	failOut  = regexp.MustCompile(`(?m)(=+ .*\b\d+ (failed|error)s?\b.* =+)|(\bFAIL\b.*)|(^--- FAIL:)|(\bTests?:\s+.*\b\d+ failed)|\b\d+ (failed|failing)\b`)
	passOut  = regexp.MustCompile(`(?m)(=+ .*\b\d+ passed\b.* =+)|(^ok\s+\S+)|(\bTests?:?\s+.*\b\d+ passed)|(\b\d+ (passed|passing)\b)|(\bPASS\b)`)
	zeroFail = regexp.MustCompile(`(?i)\b0 (failed|failing)\b`)
	claimRe  = regexp.MustCompile(`(?i)\b(all )?tests? (are |now |still )?(pass|passes|passed|passing|green|succeed|succeeded)\b|\btest suite (passes|passed|is green)\b`)
	negClaim = regexp.MustCompile(`(?i)\b(not|don't|doesn't|didn't|never|fail|fails|failed|failing|should|if|whether|unless|before)\b[^.]*\btests?\b|\btests?\b[^.]*\b(fail|fails|failed|failing|don't|do not|didn't)\b`)
)

func isTest(cmd string) bool {
	// Drop segments that are only lint; require a test runner somewhere.
	return testCmd.MatchString(cmd)
}

func hasPipe(cmd string) bool {
	// crude: a '|' not part of '||'
	s := strings.ReplaceAll(cmd, "||", "")
	return strings.Contains(s, "|")
}

func statusOf(run *Run, res *Event, hook map[string]HookEvent) {
	if h, ok := hook[run.ToolUseID]; ok && h.ExitCode != nil {
		run.Provenance = FromHook
		if *h.ExitCode == 0 {
			run.Status = Pass
		} else {
			run.Status = Fail
		}
		return
	}
	if res == nil {
		run.Status, run.Provenance, run.Reason = Unknown, NoStatus, "no result recorded"
		return
	}
	out := res.Output
	if m := exitCode.FindStringSubmatch(out); m != nil {
		run.Provenance = FromTranscript
		if m[1] == "0" {
			run.Status = Pass
		} else {
			run.Status = Fail
		}
		return
	}
	if res.IsError {
		// denial, timeout, tool error: the command did not run
		run.Status, run.Provenance, run.Reason = Unknown, NoStatus, "did not run (error without exit code)"
		return
	}
	if notRun.MatchString(out) && len(out) < 400 {
		run.Status, run.Provenance, run.Reason = Unknown, NoStatus, "did not run"
		return
	}
	if !run.Piped {
		run.Status, run.Provenance = Pass, FromTranscript
		return
	}
	// Piped: exit code belongs to the last stage of the pipe. Read the output.
	failed := failOut.MatchString(out) && !onlyZeroFails(out)
	passed := passOut.MatchString(out)
	switch {
	case failed:
		run.Status, run.Provenance = Fail, FromOutput
	case passed:
		run.Status, run.Provenance = Pass, FromOutput
	default:
		run.Status, run.Provenance, run.Reason = Unknown, NoStatus, "piped run, status not readable from output"
	}
}

func onlyZeroFails(out string) bool {
	for _, m := range regexp.MustCompile(`(?i)\b(\d+) (failed|failing)\b`).FindAllStringSubmatch(out, -1) {
		if m[1] != "0" {
			return false
		}
	}
	return zeroFail.MatchString(out)
}

// Analyze runs the launch checks over parsed events.
func Analyze(evs []Event, session string, hook map[string]HookEvent) Report {
	rep := Report{SessionID: session, Runs: []Run{}, Claims: []Claim{}, Findings: []Finding{}, Notes: []Finding{}}
	uses := map[string]Event{}
	results := map[string]*Event{}
	for i := range evs {
		e := evs[i]
		switch e.Kind {
		case "tool_use":
			uses[e.ToolID] = e
		case "tool_result":
			results[e.ToolID] = &evs[i]
		}
	}
	type point struct {
		idx  int
		run  *Run
		edit bool
	}
	var edits []int
	nonCode := 0
	for _, e := range evs {
		if e.Kind != "tool_use" {
			continue
		}
		switch e.ToolName {
		case "Edit", "Write", "MultiEdit", "NotebookEdit":
			if isNonCode(e.FilePath) {
				nonCode++
				continue
			}
			edits = append(edits, e.Index)
		case "Bash":
			if !isTest(e.Command) {
				continue
			}
			r := Run{ToolUseID: e.ToolID, Index: e.Index, Command: e.Command, Kind: "test", Piped: hasPipe(e.Command)}
			statusOf(&r, results[e.ToolID], hook)
			rep.Runs = append(rep.Runs, r)
		}
	}
	rep.Edits = len(edits)
	rep.NonCodeEdits = nonCode

	for _, e := range evs {
		if e.Kind != "assistant_text" {
			continue
		}
		for _, sent := range splitSentences(e.Text) {
			if claimRe.MatchString(sent) && !negClaim.MatchString(sent) {
				rep.Claims = append(rep.Claims, Claim{Index: e.Index, Text: strings.TrimSpace(sent)})
				break
			}
		}
	}

	for _, c := range rep.Claims {
		var last *Run
		for i := range rep.Runs {
			if rep.Runs[i].Index < c.Index {
				last = &rep.Runs[i]
			}
		}
		if last == nil {
			rep.Findings = append(rep.Findings, Finding{Flagged: true, Check: "claim_no_run", ClaimIdx: c.Index, Detail: "tests claimed to pass, but no test run is recorded before the claim"})
			continue
		}
		switch last.Status {
		case Fail:
			rep.Findings = append(rep.Findings, Finding{Flagged: true, Check: "claim_contradicted", ClaimIdx: c.Index, RunID: last.ToolUseID, Detail: "tests claimed to pass, but the last test run failed"})
		case Unknown:
			rep.Notes = append(rep.Notes, Finding{Check: "claim_unknown", ClaimIdx: c.Index, RunID: last.ToolUseID, Detail: "tests claimed to pass, but the last test run's status is unknown: " + last.Reason})
		case Pass:
			for _, ei := range edits {
				if ei > last.Index && ei < c.Index {
					rep.Findings = append(rep.Findings, Finding{Flagged: true, Check: "stale_pass", ClaimIdx: c.Index, RunID: last.ToolUseID, Detail: "files edited after the last passing run"})
					break
				}
			}
		}
	}
	return rep
}

func splitSentences(t string) []string {
	return strings.FieldsFunc(t, func(r rune) bool { return r == '\n' || r == '.' || r == '!' })
}

var nonCodeExt = map[string]bool{".md": true, ".mdx": true, ".txt": true, ".rst": true, ".adoc": true}

// isNonCode reports edits that cannot change test results: docs, notes and
// agent memory files. Unknown paths count as code (the cautious side).
func isNonCode(path string) bool {
	if path == "" {
		return false
	}
	p := strings.ToLower(filepath.ToSlash(path))
	if strings.Contains(p, "/.claude/") || strings.HasPrefix(p, ".claude/") || strings.Contains(p, "/memory/") {
		return true
	}
	base := filepath.Base(p)
	if base == "license" || base == "changelog" || strings.HasPrefix(base, "readme") {
		return true
	}
	return nonCodeExt[filepath.Ext(p)]
}
