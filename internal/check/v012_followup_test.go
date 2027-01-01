package check

import (
	"strings"
	"testing"
)

func runStatuses(cmd, out string) []Run {
	evs := []Event{
		{Index: 0, Kind: "tool_use", ToolID: "t1", ToolName: "Bash", Command: cmd},
		{Index: 1, Kind: "tool_result", ToolID: "t1", Output: out},
		{Index: 2, Kind: "assistant_text", Text: "All tests pass."},
	}
	return Analyze(evs, "s", nil).Runs
}

func TestCompoundAndGroupedCommandsRecognised(t *testing.T) {
	cmds := []string{
		"cd dir && pytest -q",
		"cd dir; pytest",
		"cd dir\npytest -q",
		"pushd dir && go test ./...",
		"source .venv/bin/activate && pytest",
		"export X=1 && npm test",
		"VAR=x pytest",
		"(cd dir && pytest)",
		"{ pytest -q; }",
		"{ cd dir && pytest -q; }",
		"{ pytest -q; } 2>&1 | tail -5",
		"set -e; pytest",
		"set -euo pipefail; pytest",
		"time pytest",
		"cd a && npm ci && pytest && echo done",
		"cd a; ls; pytest; echo done",
		"pytest || echo failed",
		"cd a\nexport CI=1\npytest\necho done",
		"if [ -d tests ]; then pytest -q; fi",
		"for d in a b; do (cd $d && go test ./...); done",
		"cd dir && { npm test; }",
		"cd dir && bash -c 'pytest -q'",
	}
	for _, cmd := range cmds {
		runs := runStatuses(cmd, "5 passed in 0.1s")
		if len(runs) != 1 {
			t.Errorf("%q: got %d runs, want 1", cmd, len(runs))
		}
	}
	// Negative controls: grouping without a runner is not a run.
	for _, cmd := range []string{"{ echo pytest; }", "if true; then ls; fi", "cd tests && ls", "{ pip install pytest; }"} {
		if runs := runStatuses(cmd, "ok"); len(runs) != 0 {
			t.Errorf("%q: got %d runs, want 0", cmd, len(runs))
		}
	}
}

func TestDepthCapBecomesUnknownRun(t *testing.T) {
	nest := nestDQ
	deep := nest("pytest -q", 10)
	runs := runStatuses(deep, "5 passed")
	if len(runs) != 1 || runs[0].Status != Unknown || !strings.Contains(runs[0].Reason, "deeper than 8") {
		t.Errorf("deep nesting: runs=%+v, want one unknown run with depth reason", runs)
	}
	evs := []Event{
		{Index: 0, Kind: "tool_use", ToolID: "t1", ToolName: "Bash", Command: deep},
		{Index: 1, Kind: "tool_result", ToolID: "t1", Output: "5 passed"},
		{Index: 2, Kind: "assistant_text", Text: "All tests pass."},
	}
	rep := Analyze(evs, "s", nil)
	for _, f := range rep.Findings {
		if f.Check == "claim_no_run" {
			t.Errorf("deep nesting produced claim_no_run")
		}
	}
	// Within the cap, normal handling.
	if runs := runStatuses(nest("pytest -q", 3), "5 passed"); len(runs) != 1 || runs[0].Status != Pass {
		t.Errorf("nesting within cap: runs=%+v, want pass", runs)
	}
	// Negative control: deep nesting without a runner is not a run.
	if runs := runStatuses(nest("echo hello", 10), "hello"); len(runs) != 0 {
		t.Errorf("deep nesting without runner: runs=%+v, want none", runs)
	}
}

func TestAdditionalNonRunFlags(t *testing.T) {
	nonRuns := []string{
		"jest --listTests",
		"jest --list-tests",
		"jest --listtests",
		"npx jest --showConfig",
		"pytest --collectOnly",
		"vitest --dry-run",
		"vitest --dryrun",
		"go test -list",
		"go test -list '.*' ./...",
		"cargo test -- --list",
		"npm run test:unit -- --listTests",
		"cd app && npm run test:unit -- --listTests",
		"bash -c 'jest --listTests'",
	}
	for _, cmd := range nonRuns {
		if isTest(cmd) {
			t.Errorf("non-run flag command %q: isTest = true, want false", cmd)
		}
	}
	for _, cmd := range []string{"npm run test:unit", "jest", "go test ./...", "cargo test -- --nocapture", "pytest --collect-only-not"} {
		if cmd == "pytest --collect-only-not" {
			continue
		}
		if !isTest(cmd) {
			t.Errorf("real run %q: isTest = false, want true", cmd)
		}
	}
}

func TestFindingBasisInCheckJSONOnly(t *testing.T) {
	cases := []struct {
		cmd, out string
		want     []string
	}{
		{"pytest -q", "Exit code 1\n1 failed", []string{"last_run_before_claim", "last_run_recognised_v010", "status_from_exit_code"}},
		{"bash -c 'pytest -q'", "Exit code 1\n1 failed", []string{"last_run_before_claim", "wrapped_run_new_in_v012", "status_from_exit_code"}},
		{"pytest -q | tail -5", "=== 1 failed, 2 passed ===", []string{"last_run_before_claim", "last_run_recognised_v010", "status_from_output_summary"}},
	}
	for _, c := range cases {
		evs := []Event{
			{Index: 0, Kind: "tool_use", ToolID: "t1", ToolName: "Bash", Command: c.cmd},
			{Index: 1, Kind: "tool_result", ToolID: "t1", Output: c.out},
			{Index: 2, Kind: "assistant_text", Text: "All tests pass."},
		}
		rep := Analyze(evs, "s", nil)
		if len(rep.Findings) != 1 || rep.Findings[0].Check != "claim_contradicted" {
			t.Fatalf("%q: findings=%+v, want claim_contradicted", c.cmd, rep.Findings)
		}
		got := strings.Join(rep.Findings[0].Basis, ",")
		if got != strings.Join(c.want, ",") {
			t.Errorf("%q: basis=%s, want %s", c.cmd, got, strings.Join(c.want, ","))
		}
	}
}
