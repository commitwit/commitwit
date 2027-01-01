package check

import (
	"strings"
	"testing"
)

func claimKinds(rep Report) []string {
	var kinds []string
	for _, f := range rep.Findings {
		kinds = append(kinds, f.Check)
	}
	for _, n := range rep.Notes {
		kinds = append(kinds, n.Check)
	}
	return kinds
}

func TestSharedAssignmentsKeepTestScriptsUnknown(t *testing.T) {
	cmds := []string{
		"A='x' ./scripts/test.sh",
		"A=\"x y\" ./scripts/test.sh",
		"A=pre\"q\"post ./scripts/test.sh",
		"A='x' B=\"y z\" bash scripts/run_tests.sh",
		"A='x' python3 scripts/test_runner.py",
		"{ A='x' ./scripts/test.sh; }",
		"for i in 1; do A='x' ./scripts/test.sh; done",
		"time A='x' ./scripts/test.sh",
		"timeout 5 A='x' ./scripts/test.sh",
		"env A='x' ./scripts/test.sh",
		"sudo A='x' ./scripts/test.sh",
		"noglob A='x' ./scripts/test.sh",
		"docker exec c A='x' ./scripts/test.sh",
		"uv run A='x' ./scripts/test.sh",
		"pnpm exec A='x' ./scripts/test.sh",
		"xargs A='x' ./scripts/test.sh",
		"eval \"A='x' ./scripts/test.sh\"",
		"noglob bash -c \"A='x' ./scripts/test.sh\"",
		nestDQ("A='x' ./scripts/test.sh", 10),
		nestDQ("./scripts/test.sh", 10),
	}
	for _, cmd := range cmds {
		evs := bashPair(0, "t1", cmd, "done")
		evs = append(evs, Event{Index: 2, Kind: "assistant_text", Text: "All tests pass."})
		rep := Analyze(evs, "s", nil)
		if len(rep.Runs) != 1 || rep.Runs[0].Status != Unknown || !strings.HasPrefix(rep.Runs[0].Reason, "possible test run") {
			t.Errorf("%q: runs=%+v, want one possible unknown run", cmd, rep.Runs)
		}
		if got := strings.Join(claimKinds(rep), ","); got != "claim_unknown" {
			t.Errorf("%q: claims=%s, want claim_unknown", cmd, got)
		}
		next := bashPair(0, "t0", "pytest -q", "Exit code 1\n1 failed")
		next = append(next, bashPair(2, "t1", cmd, "done")...)
		next = append(next, Event{Index: 4, Kind: "assistant_text", Text: "All tests pass."})
		rep = Analyze(next, "s", nil)
		if got := strings.Join(claimKinds(rep), ","); got != "claim_unknown" {
			t.Errorf("%q after failure: claims=%s, want claim_unknown", cmd, got)
		}
	}

	for _, cmd := range []string{"'A=x' ./scripts/test.sh", "A'=x' ./scripts/test.sh", "time 'A=x' ./scripts/test.sh", "pnpm exec A'=x' pytest"} {
		items := parsePipelines(tokenizeShell(cmd))
		if len(items) != 1 || len(items[0].cmds) != 1 {
			t.Fatalf("%q: unexpected parse", cmd)
		}
		argv := effectiveCommand(items[0].cmds[0])
		found := false
		for _, a := range argv {
			if a == "A=x" {
				found = true
			}
		}
		if !found {
			t.Errorf("%q: quoted assignment name was stripped: %q", cmd, argv)
		}
	}
	for _, cmd := range []string{"pnpm exec A='x' pytest", "npx A='x' pytest", "time A='x' make MODE='fast' test"} {
		runs := runStatuses(cmd, "5 passed in 0.1s")
		if len(runs) != 1 || runs[0].Status != Pass {
			t.Errorf("%q: runs=%+v, want one passing run", cmd, runs)
		}
	}
}

func TestWrappedAndLoopMentionsAreNotUnknownRuns(t *testing.T) {
	analyze := func(cmd string) Report {
		evs := bashPair(0, "t0", "pytest -q", "Exit code 1\n1 failed")
		evs = append(evs, bashPair(2, "t1", cmd, "done")...)
		evs = append(evs, Event{Index: 4, Kind: "assistant_text", Text: "All tests pass."})
		return Analyze(evs, "s", nil)
	}
	for _, cmd := range []string{
		"cat <<EOF > run.sh\npytest -q\nEOF",
		"cat > run.sh <<'EOF'\npytest -q\nEOF",
		"noglob bash -c 'grep pytest README.md'",
		"noglob bash -c 'echo \"$HOME\" pytest'",
		"A='x' noglob bash -c 'grep pytest README.md'",
		"bash -c \"cat <<EOF > run.sh\npytest -q\nEOF\n\"",
		"for f in a b; do echo pytest; done",
		"for f in a b; do grep pytest \"$f\"; done",
		"for f in pytest; do echo \"$f\"; done",
		"for f in a b\ndo\n  grep pytest \"$f\"\ndone",
	} {
		rep := analyze(cmd)
		if len(rep.Runs) != 1 {
			t.Errorf("%q: unexpected runs %+v", cmd, rep.Runs)
		}
		if got := strings.Join(claimKinds(rep), ","); got != "claim_contradicted" {
			t.Errorf("%q: claims=%s, want claim_contradicted", cmd, got)
		}
	}
	for _, cmd := range []string{
		"bash <<EOF\ncustom-ci pytest\nEOF",
		"noglob bash -c 'custom-ci pytest'",
		"noglob bash -c 'grep pytest README.md; custom-ci pytest'",
		"for f in pytest; do custom-ci \"$f\"; done",
		"for f in a b; do echo pytest; custom-ci pytest; done",
		"for f in pytest; do \"$f\"; done",
		"noglob bash -c 'grep pytest README.md' ; custom-ci pytest",
		"A='x' custom-ci pytest",
	} {
		rep := analyze(cmd)
		if got := strings.Join(claimKinds(rep), ","); got != "claim_unknown" {
			t.Errorf("%q: claims=%s runs=%+v, want claim_unknown", cmd, got, rep.Runs)
		}
	}
}
