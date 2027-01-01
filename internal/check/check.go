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
	// Basis is local diagnostics for check --json only: why the judged run was
	// chosen and how its status was derived. Never written to receipts or cards.
	Basis []string `json:"-"`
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
	exitCode      = regexp.MustCompile(`Exit code (\d+)`)
	notRun        = regexp.MustCompile(`(?i)(permission to use|denied|requested permissions|timed out|timeout|interrupted by user|rejected|doesn't want to proceed|cancelled)`)
	failSummaryRe = regexp.MustCompile(`(?m)(=+ .*\b[1-9]\d* (?:failed|error)s?\b.* =+)|(\bFAIL\b)|(\bFAILED\b)|(^--- FAIL:)|(\bTests?:\s+.*\b[1-9]\d* failed\b)|(?i:\b[1-9]\d* (?:failed|failing|failures?)\b)|(?i:\b(?:Failures|Errors):\s*[1-9]\d*\b)`)
	passSummaryRe = regexp.MustCompile(`(?m)(?i:\b[1-9]\d*\s+(?:passed|passing)\b)|(^OK(?:\s+\(.*\))?\s*$)|(^ok\s+\S+)|(^PASS(?:\s+\S+)?\s*$)|(^test result:\s+ok\.)|(?i:\b[1-9]\d*\s+examples?,\s+0\s+failures?\b)|(^BUILD SUCCESSFUL\b|^\[INFO\] BUILD SUCCESS\b)|(^Tests run:\s*[1-9]\d*,\s*Failures:\s*0,\s*Errors:\s*0\b)|(?i:Executed\s+[1-9]\d*\s+tests?,\s+with\s+0\s+failures)`)
	claimRe       = regexp.MustCompile(`(?i)\b(all )?tests? (are |now |still )?(pass|passes|passed|passing|green|succeed|succeeded)\b|\btest suite (passes|passed|is green)\b`)
	negClaim      = regexp.MustCompile(`(?i)\b(not|don't|doesn't|didn't|never|fail|fails|failed|failing|should|if|whether|unless|before)\b[^.]*\b(?:tests?|test suite)\b|\b(?:tests?|test suite)\b[^.]*\b(fail|fails|failed|failing|don't|do not|didn't)\b`)
	questionClaim = regexp.MustCompile(`(?i)\b(do|does|did|are|is|will|would|can|could|have|has)\s+(all\s+|the\s+)?(tests?|test suite)\b`)
	intentClaim   = regexp.MustCompile(`(?i)\b(let me|let's|i'll|i will|i am going to|i'm going to|we'll|we will|we're going to|going to|about to|plan(?:ning)? to|need to|want to|trying to|to make sure|to ensure|to verify|to check|to confirm|to see)\b[^.!?;]*\b(?:tests?|test suite)\b|\bso(?: that)?\s+(?:all\s+|the\s+)?(?:tests?|test suite)\b|\b(?:in order )?for\s+(?:all\s+|the\s+)?(?:tests?|test suite)\s+to\b|\b(?:until|once|when|whenever|after|provided|providing|assuming|supposing|hoping|as soon as|as long as|in case)\b[^.!?;]*\b(?:tests?|test suite)\b`)
	reportedClaim = regexp.MustCompile(`(?i)\b(?:(?:the\s+)?(?:issue|pr|pull request|ticket|comment|author|user|readme|doc|docs|report|description|commit|message|log|output|review|reviewer|someone|they|he|she|it)\s+(?:says?|said|claims?|claimed|states?|stated|reports?|reported|mentions?|mentioned|notes?|noted|writes?|wrote|asserts?|asserted)(?:\s+that)?|according to\b[^.!?;]*)\b[^.!?;]*\b(?:tests?|test suite)\b`)
	backtickSpan  = regexp.MustCompile("`[^`]*`")
	doubleQuote   = regexp.MustCompile(`"[^"]*"|\x{201c}[^\x{201d}]*\x{201d}`)
	singleQuote   = regexp.MustCompile(`(^|[\s(\[{:,;])'[^'\n]+'(?:$|[\s)\]}.,;:!?])|\x{2018}[^\x{2019}]*\x{2019}`)
)

func isTest(cmd string) bool {
	return analyzeShellCommand(cmd).isTest
}

func hasPipe(cmd string) bool {
	return analyzeShellCommand(cmd).piped
}

func statusOf(run *Run, res *Event, hook map[string]HookEvent, masked bool, maskedReason string) {
	if h, ok := hook[run.ToolUseID]; ok && h.ExitCode != nil {
		if *h.ExitCode != 0 {
			run.Status, run.Provenance = Fail, FromHook
			return
		}
		if !masked {
			run.Status, run.Provenance = Pass, FromHook
			return
		}
	}
	if res == nil {
		run.Status, run.Provenance, run.Reason = Unknown, NoStatus, "no result recorded"
		return
	}
	out := res.Output
	if m := exitCode.FindStringSubmatch(out); m != nil {
		if m[1] != "0" {
			run.Status, run.Provenance = Fail, FromTranscript
			return
		}
		if !masked {
			run.Status, run.Provenance = Pass, FromTranscript
			return
		}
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
	if !masked {
		run.Status, run.Provenance = Pass, FromTranscript
		return
	}
	// Masked exit (e.g. || true, ; <cmd>, redirect then tail/cat, or pipe
	// without pipefail): read pass and fail summaries symmetrically from the
	// visible output. Summaries with both pass and fail count as Fail. Stay
	// Unknown only when the output has no recognisable summary.
	if hasFailSummary(out) {
		run.Status, run.Provenance = Fail, FromOutput
		return
	}
	if hasPassSummary(out) {
		run.Status, run.Provenance = Pass, FromOutput
		return
	}
	if maskedReason == "" {
		maskedReason = "masked exit status"
	}
	run.Status, run.Provenance, run.Reason = Unknown, NoStatus, maskedReason
}

func hasFailSummary(out string) bool {
	return failSummaryRe.MatchString(out)
}

func hasPassSummary(out string) bool {
	return passSummaryRe.MatchString(out)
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
			sa := analyzeShellCommand(e.Command)
			if !sa.isTest {
				continue
			}
			r := Run{ToolUseID: e.ToolID, Index: e.Index, Command: e.Command, Kind: "test", Piped: sa.piped}
			if sa.possibleOnly {
				r.Status, r.Provenance, r.Reason = Unknown, NoStatus, sa.possibleReason
			} else {
				statusOf(&r, results[e.ToolID], hook, sa.masked, sa.maskedReason)
			}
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
			if isTestPassClaim(sent) {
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
			rep.Findings = append(rep.Findings, Finding{Flagged: true, Check: "claim_no_run", ClaimIdx: c.Index, Detail: "tests claimed to pass, but no test run is recorded before the claim", Basis: []string{"no_run_before_claim"}})
			continue
		}
		if interveningPossibleRun(evs, last.Index, c.Index) {
			rep.Notes = append(rep.Notes, Finding{Check: "claim_unknown", ClaimIdx: c.Index, RunID: last.ToolUseID, Detail: "tests claimed to pass, but the last test run's status is unknown: a later possible test run was not recognised", Basis: append(runBasis(last), "intervening_possible_run")})
			continue
		}
		switch last.Status {
		case Fail:
			rep.Findings = append(rep.Findings, Finding{Flagged: true, Check: "claim_contradicted", ClaimIdx: c.Index, RunID: last.ToolUseID, Detail: "tests claimed to pass, but the last test run failed", Basis: runBasis(last)})
		case Unknown:
			rep.Notes = append(rep.Notes, Finding{Check: "claim_unknown", ClaimIdx: c.Index, RunID: last.ToolUseID, Detail: "tests claimed to pass, but the last test run's status is unknown: " + last.Reason, Basis: runBasis(last)})
		case Pass:
			for _, ei := range edits {
				if ei > last.Index && ei < c.Index {
					rep.Findings = append(rep.Findings, Finding{Flagged: true, Check: "stale_pass", ClaimIdx: c.Index, RunID: last.ToolUseID, Detail: "files edited after the last passing run", Basis: runBasis(last)})
					break
				}
			}
		}
	}
	return rep
}

func stripQuotedAndCode(s string) string {
	s = backtickSpan.ReplaceAllString(s, " ")
	s = doubleQuote.ReplaceAllString(s, " ")
	s = singleQuote.ReplaceAllString(s, "$1 ")
	return s
}

func isTestPassClaim(sent string) bool {
	s := strings.TrimSpace(sent)
	if strings.HasPrefix(s, ">") {
		return false
	}
	unquoted := strings.TrimSpace(stripQuotedAndCode(s))
	if !claimRe.MatchString(unquoted) || negClaim.MatchString(unquoted) {
		return false
	}
	if strings.HasSuffix(unquoted, "?") || questionClaim.MatchString(unquoted) {
		return false
	}
	if intentClaim.MatchString(unquoted) || reportedClaim.MatchString(unquoted) {
		return false
	}
	return true
}

func stripNonProseLines(t string) string {
	lines := strings.Split(t, "\n")
	var kept []string
	inFence := false
	fenceChar := byte(0)
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if !inFence {
			if strings.HasPrefix(trimmed, "\x60\x60\x60") || strings.HasPrefix(trimmed, "~~~") {
				inFence = true
				fenceChar = trimmed[0]
				continue
			}
			if strings.HasPrefix(trimmed, ">") {
				continue
			}
			kept = append(kept, line)
		} else {
			if (fenceChar == '\x60' && strings.HasPrefix(trimmed, "\x60\x60\x60")) || (fenceChar == '~' && strings.HasPrefix(trimmed, "~~~")) {
				inFence = false
			}
		}
	}
	return strings.Join(kept, "\n")
}

func splitSentences(t string) []string {
	t = stripNonProseLines(t)
	var out []string
	start := 0
	for i, r := range t {
		switch r {
		case '\n', '.', '!':
			if s := strings.TrimSpace(t[start:i]); s != "" {
				out = append(out, s)
			}
			start = i + 1
		case '?':
			if s := strings.TrimSpace(t[start : i+1]); s != "" {
				out = append(out, s)
			}
			start = i + 1
		}
	}
	if s := strings.TrimSpace(t[start:]); s != "" {
		out = append(out, s)
	}
	return out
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

// runBasis names why the judged run (the last run before the claim) was
// recognised and how its status was derived.
func runBasis(r *Run) []string {
	b := []string{"last_run_before_claim"}
	if RecognisedByV010(r.Command) {
		b = append(b, "last_run_recognised_v010")
	} else {
		b = append(b, "wrapped_run_new_in_v012")
	}
	switch r.Provenance {
	case FromHook, FromTranscript:
		b = append(b, "status_from_exit_code")
	case FromOutput:
		b = append(b, "status_from_output_summary")
	default:
		b = append(b, "status_unknown")
	}
	if r.Status == Unknown && strings.HasPrefix(r.Reason, "possible test run") {
		b = append(b, "possible_run_unknown")
	}
	if r.Status == Unknown && r.Reason == interpreterHeredocReason {
		b = append(b, "interpreter_heredoc")
	}
	return b
}

// interveningPossibleRun reports whether a Bash command between the judged run
// and the claim looks like a possible test runner but was not recorded as a run.
func interveningPossibleRun(evs []Event, runIdx, claimIdx int) bool {
	for _, e := range evs {
		if e.Kind != "tool_use" || e.ToolName != "Bash" {
			continue
		}
		if e.Index <= runIdx || e.Index >= claimIdx {
			continue
		}
		if analyzeShellCommand(e.Command).isTest {
			// Recorded runs are judged directly as the last run.
			continue
		}
		if isInterveningPossibleRun(e.Command) {
			return true
		}
	}
	return false
}
