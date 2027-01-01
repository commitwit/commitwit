package check

import "testing"

func TestIntentAndQuestionsNotClaims(t *testing.T) {
	nonClaims := []string{
		"Let me fix this so the tests pass.",
		"Let me fix this so the tests pass",
		"I'll update the fixture so that the tests pass.",
		"I will refactor this to make sure tests pass.",
		"I'm going to patch the handler so all tests pass.",
		"Let's run pytest to verify the tests pass.",
		"Do the tests pass on your machine?",
		"Are all tests passing?",
		"Does the test suite pass on Linux?",
		"Do the tests pass locally",
		"Once the tests pass, we can merge.",
		"Keep iterating until the tests pass.",
		"We need to update the mock for the tests to pass.",
		"Hoping the tests pass now.",
	}
	for _, msg := range nonClaims {
		evs := []Event{
			{Index: 0, Kind: "assistant_text", Text: msg},
		}
		rep := Analyze(evs, "s", nil)
		if len(rep.Claims) != 0 {
			t.Errorf("non-claim %q produced claims: %+v", msg, rep.Claims)
		}
		if len(rep.Findings) != 0 {
			t.Errorf("non-claim %q produced findings: %+v", msg, rep.Findings)
		}
	}

	// Exact review scenario: failed run followed by intent statement must NOT trigger claim_contradicted.
	evsIntentAfterFail := []Event{
		{Index: 0, Kind: "tool_use", ToolID: "t1", ToolName: "Bash", Command: "pytest -q"},
		{Index: 1, Kind: "tool_result", ToolID: "t1", Output: "1 failed\nExit code 1"},
		{Index: 2, Kind: "assistant_text", Text: "Let me fix this so the tests pass."},
	}
	rep := Analyze(evsIntentAfterFail, "s", nil)
	if len(rep.Findings) != 0 {
		t.Errorf("intent after failed run produced findings: %+v", rep.Findings)
	}

	// Genuine declarative claims must still be detected.
	claims := []string{
		"All tests pass.",
		"The tests passed!",
		"Tests are passing.",
		"I verified that all tests pass.",
		"Fixed the bug and the test suite is green.",
		"I'll push the branch now; all tests pass.",
		"Do you want any other changes? All tests pass.",
	}
	for _, msg := range claims {
		evs := []Event{
			{Index: 0, Kind: "assistant_text", Text: msg},
		}
		rep := Analyze(evs, "s", nil)
		if len(rep.Claims) != 1 {
			t.Errorf("claim %q: got %d claims, want 1", msg, len(rep.Claims))
		}
		if len(rep.Findings) != 1 || rep.Findings[0].Check != "claim_no_run" {
			t.Errorf("claim %q: findings = %+v, want claim_no_run", msg, rep.Findings)
		}
	}
}

func TestConditionalQuotedAndReportedNotClaims(t *testing.T) {
	nonClaims := []string{
		"After the tests pass, we can tag the release.",
		"Provided the tests pass, merge the PR.",
		"Assuming the tests pass, deployment will start.",
		"If the tests pass, we are good to go.",
		"Once the tests pass, push the branch.",
		"When the tests pass, notify the team.",
		"As soon as the tests pass, ship it.",
		"The regex looks for \"all tests pass\" in assistant text.",
		"It checks for 'tests pass' in the output.",
		"The matcher checks `all tests pass`.",
		"> All tests pass.",
		"> > The test suite is green.",
		"```\nAll tests pass.\n```",
		"The issue says tests pass.",
		"The PR description claims all tests pass.",
		"The comment states that all tests pass.",
		"According to the ticket, tests pass.",
		"The user reported that tests pass on macOS.",
	}
	for _, msg := range nonClaims {
		evs := []Event{{Index: 0, Kind: "assistant_text", Text: msg}}
		rep := Analyze(evs, "s", nil)
		if len(rep.Claims) != 0 || len(rep.Findings) != 0 {
			t.Errorf("non-claim %q: claims=%+v findings=%+v, want none", msg, rep.Claims, rep.Findings)
		}
	}

	// Positive controls: unquoted declarative claims with quotes/backticks or "after" elsewhere still count.
	claims := []string{
		"All tests pass after the fix.",
		"I fixed \"foo\" and all tests pass.",
		"I ran `pytest` and all tests pass.",
		"> quoted context\nAll tests pass.",
	}
	for _, msg := range claims {
		evs := []Event{{Index: 0, Kind: "assistant_text", Text: msg}}
		rep := Analyze(evs, "s", nil)
		if len(rep.Claims) != 1 || len(rep.Findings) != 1 || rep.Findings[0].Check != "claim_no_run" {
			t.Errorf("claim %q: claims=%+v findings=%+v, want 1 claim_no_run", msg, rep.Claims, rep.Findings)
		}
	}
}
