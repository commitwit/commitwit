package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/commitwit/commitwit/internal/card"
)

func TestEndToEndCLIFlow(t *testing.T) {
	tmp := t.TempDir()
	keyPath := filepath.Join(tmp, "key")
	receiptPath := filepath.Join(tmp, "receipt.json")
	sha := "601acc132e27b5f8499e8db1ba4957bdbdfb7375"
	transcript := filepath.Join("..", "..", "testdata", "stale.jsonl")

	// 1. check: stale.jsonl has 1 finding -> exit 1
	if code := run([]string{"check", "--transcript", transcript, "--json"}); code != 1 {
		t.Fatalf("check exit = %d, want 1", code)
	}

	// 2. receipt: generate signed receipt
	if code := run([]string{"receipt", "--transcript", transcript, "--sha", sha, "--key", keyPath, "--out", receiptPath}); code != 0 {
		t.Fatalf("receipt exit = %d, want 0", code)
	}

	// 3. verify: valid receipt passes
	if code := run([]string{"verify", "--receipt", receiptPath, "--sha", sha}); code != 0 {
		t.Fatalf("verify valid exit = %d, want 0", code)
	}

	// 4. verify: wrong SHA fails
	if code := run([]string{"verify", "--receipt", receiptPath, "--sha", "0000000000000000000000000000000000000000"}); code != 1 {
		t.Fatalf("verify wrong SHA exit = %d, want 1", code)
	}

	// 5. verify: tampered receipt fails
	raw, err := os.ReadFile(receiptPath)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(raw), `"stale_pass":1`, `"stale_pass":0`, 1)
	if tampered == string(raw) {
		t.Fatal("failed to construct tampered receipt")
	}
	tamperedPath := filepath.Join(tmp, "tampered.json")
	if err := os.WriteFile(tamperedPath, []byte(tampered), 0o644); err != nil {
		t.Fatal(err)
	}
	if code := run([]string{"verify", "--receipt", tamperedPath, "--sha", sha}); code != 1 {
		t.Fatalf("verify tampered exit = %d, want 1", code)
	}

	// 6. card + extract + verify directly on card file
	rep, _, _, err := analyzeTranscript(transcript, "")
	if err != nil {
		t.Fatal(err)
	}
	md := card.Render(rep, raw)
	cardPath := filepath.Join(tmp, "card.md")
	if err := os.WriteFile(cardPath, []byte(md), 0o644); err != nil {
		t.Fatal(err)
	}
	if code := run([]string{"verify", "--receipt", cardPath, "--sha", sha}); code != 0 {
		t.Fatalf("verify from card exit = %d, want 0", code)
	}
}
