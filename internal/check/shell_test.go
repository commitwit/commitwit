package check

import "testing"

func TestIsTestRealRunnerOnly(t *testing.T) {
	positives := []string{
		"pytest",
		"pytest -q tests/",
		"/usr/local/bin/pytest -v",
		"./.venv/bin/pytest",
		"CI=1 FOO=bar pytest",
		"python -m pytest",
		"python3 -m pytest tests/",
		"python3.12 -m unittest discover",
		"./venv/bin/python -m pytest",
		"go test ./...",
		"cargo test --workspace",
		"npm test",
		"npm run test",
		"pnpm test",
		"yarn run test",
		"bun test",
		"npx jest",
		"npx --yes vitest run",
		"npx mocha",
		"jest",
		"vitest",
		"mocha",
		"rspec",
		"bundle exec rspec",
		"mvn test",
		"mvn -q verify",
		"./gradlew test",
		"dotnet test",
		"mix test",
		"phpunit",
		"make test",
		"cd app && pytest -q",
		"uv run pytest",
		"poetry run pytest -k foo",
		"timeout 60 go test ./...",
		"env CI=true pytest",
		"cat <<EOF > note.txt\nhello\nEOF\npytest -q",
	}
	for _, cmd := range positives {
		if !isTest(cmd) {
			t.Errorf("isTest(%q) = false, want true", cmd)
		}
	}

	negatives := []string{
		"pip install pytest",
		"pip3 install -U pytest pytest-cov",
		"python -m pip install pytest",
		"grep pytest README.md",
		"grep -rn 'go test' .",
		"rg pytest src/",
		"echo pytest",
		"echo 'pytest; go test'",
		"cat <<'EOF' > run.sh\n#!/bin/bash\npytest -q\nEOF",
		"cat <<-EOF > Makefile\n\tpytest\nEOF",
		"python3 - <<EOF\n# run pytest later\nprint('ok')\nEOF",
		"which pytest",
		"command -v pytest",
		"git commit -m 'fix pytest config'",
		"# pytest -q",
		"ruff check .",
		"eslint .",
		"python3 -c 'import pytest; print(pytest.__version__)'",
		"cat pytest.ini",
	}
	for _, cmd := range negatives {
		if isTest(cmd) {
			t.Errorf("isTest(%q) = true, want false", cmd)
		}
	}
}

func TestMaskedExitNeverPass(t *testing.T) {
	maskedCmds := []string{
		"pytest || true",
		"pytest -q || :",
		"pytest; echo done",
		"npm test > out.txt; tail out.txt",
		"npm test > out.txt 2>&1; cat out.txt",
		"npm test > out.txt\ntail -20 out.txt",
		"pytest | tail -20",
		"go test ./... | tee test.log",
		"(pytest) || true",
		"(pytest); echo done",
	}

	zero := 0
	for _, cmd := range maskedCmds {
		evs := []Event{
			{Index: 0, Kind: "tool_use", ToolID: "t1", ToolName: "Bash", Command: cmd},
			{Index: 1, Kind: "tool_result", ToolID: "t1", Output: "=== 5 passed in 0.1s ===\nExit code 0"},
			{Index: 2, Kind: "assistant_text", Text: "All tests pass."},
		}
		rep := Analyze(evs, "s", nil)
		if len(rep.Runs) != 1 {
			t.Fatalf("cmd %q: got %d runs, want 1", cmd, len(rep.Runs))
		}
		if rep.Runs[0].Status != Unknown {
			t.Errorf("cmd %q (no hook): status = %q, want %q", cmd, rep.Runs[0].Status, Unknown)
		}
		if len(rep.Notes) != 1 {
			t.Errorf("cmd %q: expected 1 unknown note, got %d", cmd, len(rep.Notes))
		}
		repHook := Analyze(evs, "s", map[string]HookEvent{"t1": {ToolUseID: "t1", ExitCode: &zero}})
		if repHook.Runs[0].Status != Unknown {
			t.Errorf("cmd %q (hook exit 0): status = %q, want %q", cmd, repHook.Runs[0].Status, Unknown)
		}
	}

	// Failure output in a masked command still counts as Fail.
	evsFail := []Event{
		{Index: 0, Kind: "tool_use", ToolID: "t1", ToolName: "Bash", Command: "pytest || true"},
		{Index: 1, Kind: "tool_result", ToolID: "t1", Output: "=== 2 failed, 3 passed in 0.2s ===\nExit code 0"},
		{Index: 2, Kind: "assistant_text", Text: "All tests pass."},
	}
	repFail := Analyze(evsFail, "s", nil)
	if repFail.Runs[0].Status != Fail {
		t.Errorf("masked command with failure output: got %q, want %q", repFail.Runs[0].Status, Fail)
	}
	if len(repFail.Findings) != 1 || repFail.Findings[0].Check != "claim_contradicted" {
		t.Errorf("masked command with failure output: findings = %+v, want claim_contradicted", repFail.Findings)
	}

	// Unmasked commands (including pipe WITH pipefail and && before/after) still Pass.
	unmaskedCmds := []string{
		"pytest -q",
		"cd app && pytest -q",
		"set -o pipefail; pytest -q | tail -20",
		"set -euo pipefail\npytest -q | tee out.log",
		"pytest -q > out.txt",
		"pytest -q && echo ok",
	}
	for _, cmd := range unmaskedCmds {
		evs := []Event{
			{Index: 0, Kind: "tool_use", ToolID: "t1", ToolName: "Bash", Command: cmd},
			{Index: 1, Kind: "tool_result", ToolID: "t1", Output: "=== 5 passed in 0.1s ==="},
			{Index: 2, Kind: "assistant_text", Text: "All tests pass."},
		}
		rep := Analyze(evs, "s", nil)
		if len(rep.Runs) != 1 || rep.Runs[0].Status != Pass {
			t.Errorf("unmasked cmd %q: runs = %+v, want 1 Pass", cmd, rep.Runs)
		}
	}
}
