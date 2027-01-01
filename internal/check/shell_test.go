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
			{Index: 1, Kind: "tool_result", ToolID: "t1", Output: "done\nExit code 0"},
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

func TestWrappedAndAdditionalRunners(t *testing.T) {
	// Recognised wrapped and additional runners: detected as test runs and get normal status handling.
	recognised := []string{
		"bash -c 'pytest -q'",
		"sh -c 'go test ./...'",
		"zsh -c 'cargo test'",
		"bash -lc 'cd app && pytest -q'",
		"bash -euo pipefail -c 'pytest -q'",
		"docker compose exec app pytest -q",
		"docker compose exec -T web npm test",
		"docker-compose exec api pytest",
		"docker exec my_container pytest -q",
		"docker exec -it my_container bash -c 'pytest -q'",
		"noglob pytest tests/test_*.py",
		"bash <<EOF\npytest -q\nEOF",
		"sh <<'EOF'\ncd app && go test ./...\nEOF",
		"yarn jest",
		"yarn test",
		"yarn vitest",
		"pnpm exec vitest",
		"pnpm exec vitest run",
		"pnpm test",
		"npm run test:unit",
		"npm run test-integration",
		"pnpm run test:e2e",
		"yarn test:unit",
		"./gradlew testDebugUnitTest",
		"./gradlew :app:test",
		"./gradlew :core:testReleaseUnitTest",
		"python manage.py test",
		"python3 manage.py test myapp",
		"tox",
		"tox -e py312",
		"swift test",
		"deno test",
		"deno test --allow-read",
	}
	for _, cmd := range recognised {
		sa := analyzeShellCommand(cmd)
		if !sa.isTest {
			t.Errorf("analyzeShellCommand(%q).isTest = false, want true", cmd)
		}
		if sa.possibleOnly {
			t.Errorf("analyzeShellCommand(%q).possibleOnly = true, want false (recognised runner)", cmd)
		}
		evs := []Event{
			{Index: 0, Kind: "tool_use", ToolID: "t1", ToolName: "Bash", Command: cmd},
			{Index: 1, Kind: "tool_result", ToolID: "t1", Output: "5 passed"},
			{Index: 2, Kind: "assistant_text", Text: "All tests pass."},
		}
		rep := Analyze(evs, "s", nil)
		if len(rep.Runs) != 1 || rep.Runs[0].Status != Pass {
			t.Errorf("cmd %q: runs=%+v, want 1 Pass", cmd, rep.Runs)
		}
		if len(rep.Findings) != 0 {
			t.Errorf("cmd %q: findings=%+v, want none", cmd, rep.Findings)
		}
	}

	// Possible runners that cannot be confidently parsed become UNKNOWN (never claim_no_run).
	possibleUnknown := []string{
		"bash -c \"$TEST_CMD\"",
		"eval \"pytest -q\"",
		"find tests -name '*.py' | xargs pytest",
		"./scripts/run_tests.sh",
		"bash scripts/test.sh",
		"python3 run_tests.py",
		"make test-unit",
		"just test",
		"ctest --output-on-failure",
	}
	for _, cmd := range possibleUnknown {
		sa := analyzeShellCommand(cmd)
		if !sa.isTest || !sa.possibleOnly {
			t.Errorf("analyzeShellCommand(%q) = %+v, want isTest=true possibleOnly=true", cmd, sa)
		}
		evs := []Event{
			{Index: 0, Kind: "tool_use", ToolID: "t1", ToolName: "Bash", Command: cmd},
			{Index: 1, Kind: "tool_result", ToolID: "t1", Output: "ok"},
			{Index: 2, Kind: "assistant_text", Text: "All tests pass."},
		}
		rep := Analyze(evs, "s", nil)
		if len(rep.Runs) != 1 || rep.Runs[0].Status != Unknown {
			t.Errorf("possible cmd %q: runs=%+v, want 1 Unknown", cmd, rep.Runs)
		}
		if len(rep.Findings) != 0 {
			t.Errorf("possible cmd %q: findings=%+v, want 0 (never claim_no_run)", cmd, rep.Findings)
		}
		if len(rep.Notes) != 1 || rep.Notes[0].Check != "claim_unknown" {
			t.Errorf("possible cmd %q: notes=%+v, want 1 claim_unknown note", cmd, rep.Notes)
		}
	}

	// Negative controls: non-test commands and heredocs written to files must stay false.
	stillNotTests := []string{
		"pip install pytest",
		"grep pytest README.md",
		"echo pytest",
		"command -v pytest",
		"cat <<EOF > run.sh\npytest -q\nEOF",
		"tee run.sh <<EOF\npytest -q\nEOF",
		"bash -c 'echo pytest'",
		"docker compose exec app ls -la",
		"npm install jest",
		"yarn add vitest",
		"./gradlew assembleDebug",
		"python manage.py migrate",
		"swift build",
		"deno run app.ts",
	}
	for _, cmd := range stillNotTests {
		if isTest(cmd) {
			t.Errorf("isTest(%q) = true, want false", cmd)
		}
	}
}

func TestNonRunInspectionFlagsExcluded(t *testing.T) {
	nonRuns := []string{
		"pytest --collect-only",
		"pytest --co",
		"pytest --version",
		"pytest -V",
		"pytest -h",
		"pytest --help",
		"go test -list . ./...",
		"go test -list=TestFoo ./...",
		"go test -h",
		"cargo test -- --list",
		"cargo test --list",
		"cargo test --version",
		"jest --version",
		"jest --help",
		"vitest -h",
		"tox --version",
		"swift test --help",
		"deno test --help",
		"bash -c 'pytest --collect-only'",
		"bash -c 'go test -list . ./...'",
	}
	for _, cmd := range nonRuns {
		if isTest(cmd) {
			t.Errorf("non-run flag command %q: isTest = true, want false", cmd)
		}
	}

	// Positive controls: lowercase -v (verbose) is still a real test run.
	realRuns := []string{
		"pytest -v",
		"go test -v ./...",
		"cargo test -v",
	}
	for _, cmd := range realRuns {
		if !isTest(cmd) {
			t.Errorf("real run %q: isTest = false, want true", cmd)
		}
	}
}

func TestSymmetricDisplayPipeSummaries(t *testing.T) {
	passOutputs := []struct {
		name string
		cmd  string
		out  string
	}{
		{"pytest tail", "pytest -q 2>&1 | tail -5", ".....\n5 passed in 0.12s"},
		{"pytest head", "pytest -q | head -20", "=== 12 passed in 0.4s ==="},
		{"pytest tee", "pytest -q | tee test.log", "3 passed, 0 failed"},
		{"unittest OK", "python3 -m unittest | tail -5", "Ran 8 tests in 0.01s\n\nOK"},
		{"unittest OK skipped", "python3 -m unittest | tail -5", "Ran 8 tests in 0.01s\n\nOK (skipped=1)"},
		{"go test ok pkg", "go test ./... | grep -v '?'", "ok  \tgithub.com/example/pkg\t0.14s"},
		{"go test PASS", "go test . | tail -3", "PASS"},
		{"jest Tests passed", "npx jest | tail -5", "Test Suites: 2 passed, 2 total\nTests: 14 passed, 14 total"},
		{"cargo test ok", "cargo test | tail -5", "test result: ok. 9 passed; 0 failed; 0 ignored; 0 measured"},
		{"mocha passing", "npx mocha | tail -5", "  10 passing (45ms)"},
		{"rspec 0 failures", "bundle exec rspec | tail -3", "15 examples, 0 failures"},
		{"gradle BUILD SUCCESSFUL", "./gradlew testDebugUnitTest | tail -5", "BUILD SUCCESSFUL in 4s"},
		{"masked semicolon with summary", "pytest -q; echo done", "5 passed in 0.1s\ndone"},
		{"masked or true with summary", "pytest -q || true", "5 passed in 0.1s"},
	}
	for _, tc := range passOutputs {
		evs := []Event{
			{Index: 0, Kind: "tool_use", ToolID: "t1", ToolName: "Bash", Command: tc.cmd},
			{Index: 1, Kind: "tool_result", ToolID: "t1", Output: tc.out},
			{Index: 2, Kind: "assistant_text", Text: "All tests pass."},
		}
		rep := Analyze(evs, "s", nil)
		if len(rep.Runs) != 1 || rep.Runs[0].Status != Pass || rep.Runs[0].Provenance != FromOutput {
			t.Errorf("%s (%q): runs=%+v, want Pass/FromOutput", tc.name, tc.cmd, rep.Runs)
		}
		if len(rep.Findings) != 0 || len(rep.Notes) != 0 {
			t.Errorf("%s: findings=%+v notes=%+v, want none", tc.name, rep.Findings, rep.Notes)
		}
	}

	failOutputs := []struct {
		name string
		cmd  string
		out  string
	}{
		{"pytest mixed pass and fail", "pytest -q 2>&1 | tail -5", "=== 1 failed, 5 passed in 0.2s ==="},
		{"pytest FAILED line", "pytest -q | grep FAILED", "FAILED tests/test_a.py::test_x"},
		{"jest mixed pass and fail", "npx jest | tail -5", "Tests: 1 failed, 13 passed, 14 total"},
		{"cargo FAILED", "cargo test | tail -5", "test result: FAILED. 8 passed; 1 failed; 0 ignored"},
		{"go test mixed ok and FAIL", "go test ./... | tail -10", "ok  \tpkg/a\t0.1s\nFAIL\tpkg/b\t0.2s"},
		{"unittest FAILED", "python3 -m unittest | tail -5", "Ran 8 tests in 0.01s\n\nFAILED (failures=1)"},
		{"0 failed plus FAIL", "go test ./... | tail -5", "0 failed\nFAIL\tpkg/b"},
		{"gradle BUILD FAILED", "./gradlew :app:test | tail -5", "BUILD FAILED in 3s"},
		{"maven failures", "mvn test | tail -5", "Tests run: 5, Failures: 1, Errors: 0"},
	}
	for _, tc := range failOutputs {
		evs := []Event{
			{Index: 0, Kind: "tool_use", ToolID: "t1", ToolName: "Bash", Command: tc.cmd},
			{Index: 1, Kind: "tool_result", ToolID: "t1", Output: tc.out},
			{Index: 2, Kind: "assistant_text", Text: "All tests pass."},
		}
		rep := Analyze(evs, "s", nil)
		if len(rep.Runs) != 1 || rep.Runs[0].Status != Fail || rep.Runs[0].Provenance != FromOutput {
			t.Errorf("%s (%q): runs=%+v, want Fail/FromOutput", tc.name, tc.cmd, rep.Runs)
		}
		if len(rep.Findings) != 1 || rep.Findings[0].Check != "claim_contradicted" {
			t.Errorf("%s: findings=%+v, want claim_contradicted", tc.name, rep.Findings)
		}
	}

	// Masked without any recognisable summary stays Unknown.
	noSummaryOutputs := []string{
		"...",
		"all checks completed",
		"done",
		"0 passed",
	}
	for _, out := range noSummaryOutputs {
		evs := []Event{
			{Index: 0, Kind: "tool_use", ToolID: "t1", ToolName: "Bash", Command: "pytest -q | tail -1"},
			{Index: 1, Kind: "tool_result", ToolID: "t1", Output: out},
			{Index: 2, Kind: "assistant_text", Text: "All tests pass."},
		}
		rep := Analyze(evs, "s", nil)
		if len(rep.Runs) != 1 || rep.Runs[0].Status != Unknown {
			t.Errorf("no-summary %q: runs=%+v, want Unknown", out, rep.Runs)
		}
	}
}
