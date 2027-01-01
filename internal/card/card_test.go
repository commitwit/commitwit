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
		if len(args) >= 2 && args[0] == "api" && args[1] == "user" {
			return []byte("alice\n"), nil
		}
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
	if len(calls) != 3 {
		t.Fatalf("expected 3 gh calls, got %d", len(calls))
	}
	if calls[2].name != "gh" || strings.Join(calls[2].args, " ") != "pr comment 17 --body-file -" || calls[2].stdin != "card body" {
		t.Fatalf("unexpected create call: %+v", calls[2])
	}

	// Case 2: existing comment 99 authored by caller (case-insensitive) -> gh api -X PATCH
	calls = nil
	res, err = Post(17, "commitwit/demo", "updated body", func(stdin string, name string, args ...string) ([]byte, error) {
		calls = append(calls, call{stdin: stdin, name: name, args: args})
		if len(calls) == 1 {
			return []byte("Alice\n"), nil
		}
		if len(calls) == 2 {
			return []byte("88\tbob\n99\talice\n100\tcharlie\n"), nil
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
	if strings.Join(calls[2].args, " ") != wantPatch || calls[2].stdin != "updated body" {
		t.Fatalf("unexpected patch call: %+v", calls[2])
	}

	// Case 3: existing marker comment authored by someone else -> must create new comment, never PATCH theirs
	calls = nil
	res, err = Post(17, "commitwit/demo", "new card body", func(stdin string, name string, args ...string) ([]byte, error) {
		calls = append(calls, call{stdin: stdin, name: name, args: args})
		if len(calls) == 1 {
			return []byte("alice\n"), nil
		}
		if len(calls) == 2 {
			return []byte("88\tbob\n"), nil
		}
		return []byte("https://github.com/commitwit/demo/pull/17#issuecomment-101"), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Updated {
		t.Fatalf("expected Updated=false when only other user's comment exists, got %+v", res)
	}
	wantCreate := "pr comment 17 --body-file - --repo commitwit/demo"
	if strings.Join(calls[2].args, " ") != wantCreate || calls[2].stdin != "new card body" {
		t.Fatalf("unexpected create call: %+v", calls[2])
	}
}

func TestRenderCapsRowsAndTotalSizePreservingReceipt(t *testing.T) {
	var secrets []check.SecretFinding
	for i := 0; i < 400; i++ {
		secrets = append(secrets, check.SecretFinding{
			Check:       check.SecretCheckName,
			Rule:        "b",
			SecretType:  "env_value",
			Placeholder: "<SECRET:env_value#1>",
			Location: check.SecretLocation{
				Step:      i + 1,
				Tool:      "Read",
				PathClass: ".env*",
				PathHash:  "0123456789abcdef0123456789abcdef",
			},
		})
	}
	var runs []check.Run
	for i := 0; i < 80; i++ {
		runs = append(runs, check.Run{ToolUseID: "r", Status: check.Pass, Provenance: check.FromTranscript})
	}
	rep := check.Report{Runs: runs, Edits: 3}
	receiptJSON := []byte(`{"schema_version":"v1","counts":{"findings":400}}`)

	md := RenderWithSecrets(rep, secrets, receiptJSON)
	if !strings.Contains(md, "### CommitWit — 400 findings") {
		t.Fatalf("expected full count 400 in headline:\n%s", md[:200])
	}
	if !strings.Contains(md, "+350 more secret exposure findings not shown.") {
		t.Errorf("expected +350 more secret exposure line")
	}
	if !strings.Contains(md, "+30 more test runs not shown.") {
		t.Errorf("expected +30 more test runs line")
	}
	if len(md) > MaxCardBytes {
		t.Errorf("card length %d exceeds MaxCardBytes %d", len(md), MaxCardBytes)
	}
	got, found, err := ExtractReceipt(md)
	if err != nil || !found || string(got) != string(receiptJSON) {
		t.Fatalf("ExtractReceipt failed after row cap: found=%v err=%v got=%q", found, err, got)
	}

	// Verify hard byte cap when individual details are huge.
	hugeDetail := strings.Repeat("x", 2000)
	var hugeFindings []check.Finding
	for i := 0; i < 50; i++ {
		hugeFindings = append(hugeFindings, check.Finding{
			Check:   "claim_no_run",
			Flagged: true,
			Detail:  hugeDetail,
		})
	}
	mdHuge := Render(check.Report{Findings: hugeFindings}, receiptJSON)
	if len(mdHuge) > MaxCardBytes {
		t.Errorf("truncated card length %d exceeds MaxCardBytes %d", len(mdHuge), MaxCardBytes)
	}
	if !strings.Contains(mdHuge, strings.TrimSpace(TruncationNote)) {
		t.Errorf("expected deterministic truncation note in oversized card")
	}
	got2, found2, err2 := ExtractReceipt(mdHuge)
	if err2 != nil || !found2 || string(got2) != string(receiptJSON) {
		t.Fatalf("ExtractReceipt failed after byte truncation: found=%v err=%v", found2, err2)
	}
}
