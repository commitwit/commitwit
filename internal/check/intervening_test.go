package check

import (
	"strings"
	"testing"
)

func bashPair(idx int, id, cmd, out string) []Event {
	return []Event{
		{Index: idx, Kind: "tool_use", ToolID: id, ToolName: "Bash", Command: cmd},
		{Index: idx + 1, Kind: "tool_result", ToolID: id, Output: out},
	}
}

func TestInterveningPossibleRunMakesUnknown(t *testing.T) {
	later := []string{
		"cd app && ./scripts/check_everything.sh --runner pytest",
		"custom-ci pytest",
		"hatch run test-all --runner ctest",
		"./bin/ci pytest-suite",
	}
	for _, cmd := range later {
		evs := bashPair(0, "t1", "pytest -q", "Exit code 1\n1 failed")
		evs = append(evs, bashPair(2, "t2", cmd, "done")...)
		evs = append(evs, Event{Index: 4, Kind: "assistant_text", Text: "All tests pass."})
		rep := Analyze(evs, "s", nil)
		for _, f := range rep.Findings {
			if f.Check == "claim_contradicted" || f.Check == "stale_pass" {
				t.Errorf("%q: got finding %s, want unknown", cmd, f.Check)
			}
		}
		if len(rep.Notes) != 1 || !strings.Contains(strings.Join(rep.Notes[0].Basis, ","), "intervening_possible_run") {
			t.Errorf("%q: notes=%+v, want one note with intervening_possible_run", cmd, rep.Notes)
		}
	}

	// Old failure, unrecognised runner-like command, then claim: unknown, not contradicted.
	evs := bashPair(0, "t1", "go test ./...", "Exit code 1\nFAIL")
	for i := 0; i < 5; i++ {
		evs = append(evs, bashPair(2+2*i, "m", "ls", "x")...)
	}
	evs = append(evs, bashPair(20, "t2", "./bin/ci pytest-suite", "done")...)
	evs = append(evs, Event{Index: 22, Kind: "assistant_text", Text: "All tests pass."})
	rep := Analyze(evs, "s", nil)
	if len(rep.Findings) != 0 {
		t.Errorf("old failure then unrecognised runner-like command: findings=%+v, want none", rep.Findings)
	}

	// Mentions do not count as intervening possible runs.
	for _, cmd := range []string{"pip install pytest", "grep pytest README.md", "echo pytest", "command -v pytest", "cat <<EOF > run.sh\npytest -q\nEOF"} {
		evs := bashPair(0, "t1", "pytest -q", "Exit code 1\n1 failed")
		evs = append(evs, bashPair(2, "t2", cmd, "")...)
		evs = append(evs, Event{Index: 4, Kind: "assistant_text", Text: "All tests pass."})
		rep := Analyze(evs, "s", nil)
		if len(rep.Findings) != 1 || rep.Findings[0].Check != "claim_contradicted" {
			t.Errorf("mention %q: findings=%+v, want claim_contradicted", cmd, rep.Findings)
		}
	}
}

func TestNewRunnerFormsRecognised(t *testing.T) {
	for _, cmd := range []string{
		"FOO=1 \\\n  BAR=2 \\\n  python3.11 -m pytest -q",
		"python3.11 -m pytest",
		"python3 -m pytest",
		"docker run --rm -e \"X=y\" node:20 npx jest",
		"docker compose run --rm -e \"X=y\" app npx jest",
		"docker exec -e X=y c1 npx jest",
		"pnpm --filter pkg exec vitest run",
		"pnpm -r exec vitest run",
		"pnpm --filter x test",
		"npm --workspace x test",
		"yarn workspace x test",
	} {
		if runs := runStatuses(cmd, "5 passed"); len(runs) != 1 {
			t.Errorf("%q: got %d runs, want 1", cmd, len(runs))
		}
	}
}

func TestGenericTestWordsAreNotInterveningRuns(t *testing.T) {
	for _, cmd := range []string{
		"cd app && ./scripts/check_everything.sh --with-tests",
		"nox -s tests",
		"hatch run test-all",
		"custom-tool test",
	} {
		evs := bashPair(0, "t1", "pytest -q", "Exit code 1\n1 failed")
		evs = append(evs, bashPair(2, "t2", cmd, "done")...)
		evs = append(evs, Event{Index: 4, Kind: "assistant_text", Text: "All tests pass."})
		rep := Analyze(evs, "s", nil)
		if len(rep.Findings) != 1 || rep.Findings[0].Check != "claim_contradicted" {
			t.Errorf("%q: findings=%+v notes=%+v, want claim_contradicted", cmd, rep.Findings, rep.Notes)
		}
	}
}
