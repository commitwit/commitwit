package check

import "testing"

func TestMaskedReasonText(t *testing.T) {
	cases := []struct {
		cmd  string
		want string
	}{
		{"go test ./... | tail -3", "piped run, status not readable from output"},
		{"go test ./... || true", "masked exit status (||)"},
		{"go test ./...; echo finished", "masked exit status (;)"},
		{"npm test > results.txt; tail results.txt", "masked exit status (;)"},
		{"npm test > results.txt\ncat results.txt", "masked exit status (subsequent command)"},
	}
	for _, c := range cases {
		a := analyzeShellCommand(c.cmd)
		if !a.masked || a.maskedReason != c.want {
			t.Errorf("%q: masked=%v reason=%q, want masked with reason %q", c.cmd, a.masked, a.maskedReason, c.want)
		}
		zero := 0
		evs := []Event{
			{Index: 0, Kind: "tool_use", ToolID: "synthetic", ToolName: "Bash", Command: c.cmd},
			{Index: 1, Kind: "tool_result", ToolID: "synthetic", Output: "all checks completed"},
		}
		for _, hook := range []map[string]HookEvent{nil, {"synthetic": {ExitCode: &zero}}} {
			r := Analyze(evs, "synthetic", hook)
			if len(r.Runs) != 1 || r.Runs[0].Status != Unknown {
				t.Errorf("%q: runs=%+v, want one unknown run", c.cmd, r.Runs)
			}
		}
	}
}
