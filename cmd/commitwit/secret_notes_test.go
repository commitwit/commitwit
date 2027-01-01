package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/commitwit/commitwit/internal/card"
	"github.com/commitwit/commitwit/internal/check"
)

type exposureResult struct {
	SecretFindings []check.SecretFinding `json:"secret_findings"`
	SecretNotes    []check.SecretNote    `json:"secret_notes"`
}

func TestCleanLookalikeSecretFixtures(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", "..", "testdata", "secrets", "clean_lookalike_*.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 10 {
		t.Fatalf("got %d clean lookalike fixtures, want 10", len(files))
	}
	for _, f := range files {
		t.Run(filepath.Base(f), func(t *testing.T) {
			out, errOut, code := capture(t, []string{"check", "--transcript", f, "--json", "--secrets"})
			if code != 0 {
				t.Errorf("exit %d: %s\n%s", code, errOut, out)
			}
			var d exposureResult
			if err := json.Unmarshal([]byte(out), &d); err != nil {
				t.Fatal(err)
			}
			if len(d.SecretFindings) != 0 {
				t.Errorf("unexpected secret findings: %+v", d.SecretFindings)
			}
		})
	}
}

func TestSecretPathReadsAreUnknownNotes(t *testing.T) {
	tmp := t.TempDir()
	fixture := filepath.Join("..", "..", "testdata", "secrets", "path_reads.jsonl")
	key := filepath.Join(tmp, "synthetic-signing-key")
	sha := "ad16cef14bb323fd7bc3a4e5d01d9bc94dcb502c"

	out, errOut, code := capture(t, []string{"check", "--transcript", fixture, "--json", "--secrets"})
	if code != 0 {
		t.Fatalf("exit %d: %s\n%s", code, errOut, out)
	}
	var d exposureResult
	if err := json.Unmarshal([]byte(out), &d); err != nil {
		t.Fatal(err)
	}
	if len(d.SecretFindings) != 0 || len(d.SecretNotes) != 2 {
		t.Fatalf("got %d findings and %d notes, want 0 and 2:\n%s", len(d.SecretFindings), len(d.SecretNotes), out)
	}
	for _, n := range d.SecretNotes {
		if n.Status != check.Unknown || n.Rule != "a" {
			t.Errorf("unexpected note: %+v", n)
		}
	}
	plain, _, code := capture(t, []string{"check", "--transcript", fixture, "--secrets"})
	if code != 0 || strings.Count(plain, "[note: secret_exposure]") != 2 || !strings.Contains(plain, "unknown: 2") {
		t.Errorf("plain check exit %d:\n%s", code, plain)
	}

	md, errOut, code := capture(t, []string{"card", "--transcript", fixture, "--sha", sha, "--key", key, "--secrets"})
	if code != 0 {
		t.Fatalf("card exit %d: %s", code, errOut)
	}
	_, notes, ok := strings.Cut(md, "#### Notes (unknown status)")
	if !ok {
		t.Fatalf("card missing notes section:\n%s", md)
	}
	if i := strings.Index(notes, "<!--"); i >= 0 {
		notes = notes[:i]
	}
	tick := string(rune(96))
	for p, class := range map[string]string{"certs/client.key": "*.key", "~/.ssh/config": "~/.ssh/*"} {
		h := sha256.Sum256([]byte(p))
		want := fmt.Sprintf("%s%s%s path sha256 %s%s%s", tick, class, tick, tick, hex.EncodeToString(h[:])[:12], tick)
		if !strings.Contains(notes, want) {
			t.Errorf("card notes missing %q:\n%s", want, md)
		}
		if strings.Contains(md, p) || strings.Contains(out, p) || strings.Contains(plain, p) {
			t.Errorf("output exposes clear path %q", p)
		}
	}
	if strings.Contains(md, "#### Secret exposure") || !strings.Contains(md, "#### Notes (unknown status)") || !strings.Contains(md, "no findings") {
		t.Errorf("notes rendered as findings:\n%s", md)
	}
	for _, encoded := range [][]byte{func() []byte {
		b, _, _ := card.ExtractReceipt(md)
		return b
	}()} {
		var rec struct {
			Payload struct {
				Counts struct {
					Findings int            `json:"findings"`
					Notes    int            `json:"notes"`
					ByCheck  map[string]int `json:"findings_by_check"`
				} `json:"counts"`
			} `json:"payload"`
		}
		if err := json.Unmarshal(encoded, &rec); err != nil {
			t.Fatal(err)
		}
		if rec.Payload.Counts.Findings != 0 || rec.Payload.Counts.Notes != 2 || rec.Payload.Counts.ByCheck["secret_exposure"] != 0 {
			t.Errorf("unexpected receipt counts: %+v", rec.Payload.Counts)
		}
	}

	shown, _, _ := capture(t, []string{"check", "--transcript", fixture, "--json", "--secrets", "--show-paths"})
	var sd exposureResult
	if err := json.Unmarshal([]byte(shown), &sd); err != nil {
		t.Fatal(err)
	}
	if len(sd.SecretNotes) != 2 || sd.SecretNotes[0].Location.Path != "certs/client.key" {
		t.Errorf("--show-paths did not show local note path:\n%s", shown)
	}
}

func TestSecretReadWithValueStillReportsValue(t *testing.T) {
	fixture := filepath.Join("..", "..", "testdata", "secrets", "all_types.jsonl")
	out, _, code := capture(t, []string{"check", "--transcript", fixture, "--json", "--secrets"})
	if code != 1 {
		t.Fatalf("exit %d", code)
	}
	var d exposureResult
	if err := json.Unmarshal([]byte(out), &d); err != nil {
		t.Fatal(err)
	}
	rules := map[string]int{}
	for _, f := range d.SecretFindings {
		rules[f.Rule]++
	}
	if rules["a"] != 0 || rules["b"] != 23 || rules["c"] != 4 {
		t.Errorf("rules = %v, want a=0 b=23 c=4", rules)
	}
}

func TestCardMixesClaimAndSecretNotes(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "testdata", "secrets", "path_reads.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	unknown, err := os.ReadFile(filepath.Join("..", "..", "testdata", "piped_unknown.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	// Use distinct tool IDs in the combined transcript.
	combined := strings.ReplaceAll(string(b), "\"tu", "\"secret-tu") + string(unknown)
	f := filepath.Join(t.TempDir(), "combined.jsonl")
	if err := os.WriteFile(f, []byte(combined), 0600); err != nil {
		t.Fatal(err)
	}
	md, errOut, code := capture(t, []string{"card", "--transcript", f, "--sha", "ad16cef14bb323fd7bc3a4e5d01d9bc94dcb502c", "--key", filepath.Join(t.TempDir(), "key"), "--secrets"})
	if code != 0 {
		t.Fatalf("card exit %d: %s", code, errOut)
	}
	if strings.Count(md, "#### Notes (unknown status)") != 1 || !strings.Contains(md, "claim_unknown") || strings.Count(md, "**secret_exposure** (_unknown_)") != 2 {
		t.Errorf("combined notes not rendered once together:\n%s", md)
	}
}
