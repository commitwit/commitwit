package card

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"github.com/commitwit/commitwit/internal/check"
	"github.com/commitwit/commitwit/internal/receipt"
)

func TestRenderFindingsStalePassProvenanceAndReceiptRoundTrip(t *testing.T) {
	rep := check.Report{
		Runs: []check.Run{
			{ToolUseID: "r1", Status: check.Pass, Provenance: check.FromHook},
			{ToolUseID: "r2", Status: check.Fail, Provenance: check.FromOutput, Piped: true},
		},
		Edits:  2,
		Claims: []check.Claim{{Index: 5, Text: "All tests pass"}},
		Findings: []check.Finding{
			{Check: "stale_pass", Flagged: true, RunID: "r1", Detail: "files edited after the last passing run"},
			{Check: "claim_contradicted", Flagged: true, RunID: "r2", Detail: "tests claimed to pass, but the last test run failed"},
			{Check: "claim_no_run", Flagged: true, Detail: "tests claimed to pass, but no test run is recorded before the claim"},
		},
	}

	sha := "601acc132e27b5f8499e8db1ba4957bdbdfb7375"
	p, err := receipt.Build(receipt.BuildInput{
		Report:          rep,
		TranscriptBytes: []byte("transcript"),
		CommitSHA:       sha,
		ToolVersion:     "0.0.1-dev",
		Now:             time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	_, rawReceipt, err := receipt.Sign(p, pub, priv)
	if err != nil {
		t.Fatal(err)
	}

	md := Render(rep, rawReceipt)

	for _, want := range []string{
		"### CommitWit — 3 findings",
		"Test runs: **2**",
		"Findings: **3**",
		"Unknown-status notes: **0**",
		"files edited after the last passing run",
		"_hook exit code_",
		"_read from output_",
		"_no run_",
		ReceiptPrefix,
	} {
		if !strings.Contains(md, want) {
			t.Fatalf("card missing %q:\n%s", want, md)
		}
	}

	gotReceipt, found, err := ExtractReceipt(md)
	if err != nil || !found {
		t.Fatalf("ExtractReceipt failed: found=%v err=%v", found, err)
	}
	if _, err := receipt.Verify(gotReceipt, sha, pub); err != nil {
		t.Fatalf("Verify on extracted receipt failed: %v", err)
	}
}

func TestRenderUnknownAsNoteNeverFindingAndRedactsSecrets(t *testing.T) {
	rep := check.Report{
		Runs: []check.Run{
			{ToolUseID: "r1", Status: check.Unknown, Provenance: check.NoStatus, Reason: "piped run"},
		},
		Claims:   []check.Claim{{Index: 2, Text: "tests pass"}},
		Findings: []check.Finding{},
		Notes: []check.Finding{
			{
				Check:  "claim_unknown",
				RunID:  "r1",
				Detail: "status unknown near ghp_1234567890abcdefghijklmnopqrstuvwxyzABCD and AKIAIOSFODNN7EXAMPLE",
			},
		},
	}

	md := Render(rep, nil)

	if !strings.Contains(md, "### CommitWit — no findings") {
		t.Fatalf("unknown status should not produce findings headline:\n%s", md)
	}
	if strings.Contains(md, "#### Findings") {
		t.Fatalf("unknown status must not appear under Findings:\n%s", md)
	}
	if !strings.Contains(md, "#### Notes (unknown status)") {
		t.Fatalf("expected Notes section:\n%s", md)
	}
	if !strings.Contains(md, "Findings: **0**") || !strings.Contains(md, "Unknown-status notes: **1**") {
		t.Fatalf("unexpected counts:\n%s", md)
	}
	if strings.Contains(md, "1234567890") || strings.Contains(md, "IOSFODNN7") {
		t.Fatalf("secret leaked into card:\n%s", md)
	}
	if !strings.Contains(md, "ghp_\u2026") || !strings.Contains(md, "AKIA\u2026") {
		t.Fatalf("expected 4-char redacted prefixes:\n%s", md)
	}
}

func TestPostCreateAndUpdate(t *testing.T) {
	type call struct {
		stdin string
		name  string
		args  []string
	}

	// Case 1: no existing comment -> gh pr comment
	var calls []call
	res, err := Post(17, "", "card body", func(stdin string, name string, args ...string) ([]byte, error) {
		calls = append(calls, call{stdin: stdin, name: name, args: args})
		if len(args) > 0 && args[0] == "api" {
			return []byte(""), nil
		}
		return []byte("https://github.com/org/repo/pull/17#issuecomment-1"), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Updated {
		t.Fatal("expected Updated=false for new comment")
	}
	if len(calls) != 2 {
		t.Fatalf("expected 2 gh calls, got %d", len(calls))
	}
	if calls[1].name != "gh" || strings.Join(calls[1].args, " ") != "pr comment 17 --body-file -" || calls[1].stdin != "card body" {
		t.Fatalf("unexpected create call: %+v", calls[1])
	}

	// Case 2: existing comment 99 -> gh api -X PATCH
	calls = nil
	res, err = Post(17, "commitwit/demo", "updated body", func(stdin string, name string, args ...string) ([]byte, error) {
		calls = append(calls, call{stdin: stdin, name: name, args: args})
		if len(calls) == 1 {
			return []byte("99\n"), nil
		}
		return []byte("{}"), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Updated || res.CommentID != "99" {
		t.Fatalf("expected Updated=true CommentID=99, got %+v", res)
	}
	wantPatch := "api -X PATCH repos/commitwit/demo/issues/comments/99 -F body=@-"
	if strings.Join(calls[1].args, " ") != wantPatch || calls[1].stdin != "updated body" {
		t.Fatalf("unexpected patch call: %+v", calls[1])
	}
}
