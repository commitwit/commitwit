package check

import "testing"

func TestFixtures(t *testing.T) {
	want := map[string]string{
		"pass_claim_ok": "", "negated": "",
		"contradicted": "claim_contradicted", "piped_failed": "claim_contradicted",
		"no_run": "claim_no_run", "lint_only": "claim_no_run",
		"stale": "stale_pass", "path_runner": "", "docs_edit_after_pass": "",
		"denied": "note", "piped_unknown": "note",
	}
	for name, w := range want {
		evs, s, err := ReadTranscript("../../testdata/" + name + ".jsonl")
		if err != nil {
			t.Fatal(err)
		}
		r := Analyze(evs, s, nil)
		got := ""
		if len(r.Findings) > 0 {
			got = r.Findings[0].Check
		} else if len(r.Notes) > 0 {
			got = "note"
		}
		if got != w {
			t.Errorf("%s: got %q, want %q", name, got, w)
		}
	}
}
