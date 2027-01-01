package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// secretLike finds the synthetic secret values in a fixture by re-extracting
// them from the transcript text with broad token patterns. The test fails if
// any such token appears in any output byte.
var secretLike = regexp.MustCompile(`sk-ant-[A-Za-z0-9_\-]{20,}|sk-proj-[A-Za-z0-9_\-]{20,}|sk-[A-Za-z0-9]{32,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,}|sk_live_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9]{16,}|xoxb-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_\-]{35}|eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+`)

func capture(t *testing.T, args []string) (string, string, int) {
	t.Helper()
	oldOut, oldErr := os.Stdout, os.Stderr
	rOut, wOut, _ := os.Pipe()
	rErr, wErr, _ := os.Pipe()
	os.Stdout, os.Stderr = wOut, wErr
	code := run(args)
	wOut.Close()
	wErr.Close()
	os.Stdout, os.Stderr = oldOut, oldErr
	var bo, be bytes.Buffer
	io.Copy(&bo, rOut)
	io.Copy(&be, rErr)
	return bo.String(), be.String(), code
}

func TestNoRawSecretInAnyOutput(t *testing.T) {
	fixture := filepath.Join("..", "..", "testdata", "secrets", "all_types.jsonl")
	raw, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatal(err)
	}
	values := map[string]bool{}
	for _, v := range secretLike.FindAllString(string(raw), -1) {
		values[v] = true
	}
	// Values that do not have a distinctive prefix, taken from the fixture lines.
	for _, re := range []string{`AWS_SECRET_ACCESS_KEY=([^\\]+)`, `svcuser:([^@]+)@`, `app:([^@]+)@db`, `API_TOKEN=([^\\]+)`, `DB_PASSWORD=([^\\]+)`, `SESSION_SIGNING=([^\\]+)`} {
		for _, m := range regexp.MustCompile(re).FindAllStringSubmatch(string(raw), -1) {
			values[m[1]] = true
		}
	}
	if len(values) < 15 {
		t.Fatalf("expected at least 15 distinct secret values in fixture, found %d", len(values))
	}

	tmp := t.TempDir()
	key := filepath.Join(tmp, "key")
	sha := "ad16cef14bb323fd7bc3a4e5d01d9bc94dcb502c"
	receiptFile := filepath.Join(tmp, "receipt.json")

	var outputs []string
	for _, args := range [][]string{
		{"check", "--transcript", fixture, "--json", "--secrets"},
		{"check", "--transcript", fixture, "--secrets"},
		{"receipt", "--transcript", fixture, "--sha", sha, "--key", key, "--secrets"},
		{"receipt", "--transcript", fixture, "--sha", sha, "--key", key, "--out", receiptFile, "--secrets"},
		{"card", "--transcript", fixture, "--sha", sha, "--key", key, "--secrets"},
	} {
		out, errOut, code := capture(t, args)
		if code != 0 && code != 1 {
			t.Fatalf("%v exit %d: %s", args, code, errOut)
		}
		outputs = append(outputs, out, errOut)
	}
	if b, err := os.ReadFile(receiptFile); err == nil {
		outputs = append(outputs, string(b))
	} else {
		t.Fatal(err)
	}
	for _, o := range outputs {
		for v := range values {
			if strings.Contains(o, v) {
				t.Errorf("raw secret value leaked into output")
			}
		}
	}

	checkOut, _, _ := capture(t, []string{"check", "--transcript", fixture, "--json", "--secrets"})
	if !strings.Contains(checkOut, "<SECRET:github_token#1>") || strings.Contains(checkOut, `\u003cSECRET`) {
		t.Errorf("expected literal placeholders in check JSON:\n%s", checkOut)
	}
	var parsed struct {
		SecretFindings []map[string]any `json:"secret_findings"`
	}
	if err := json.Unmarshal([]byte(checkOut), &parsed); err != nil {
		t.Fatal(err)
	}
	allowed := map[string]bool{"check": true, "rule": true, "secret_type": true, "placeholder": true, "location": true}
	for _, f := range parsed.SecretFindings {
		for k := range f {
			if !allowed[k] {
				t.Errorf("secret finding has unexpected field %q", k)
			}
		}
	}
	receiptOut, _, _ := capture(t, []string{"receipt", "--transcript", fixture, "--sha", sha, "--key", key, "--secrets"})
	if !strings.Contains(receiptOut, `"secret_exposure":`) {
		t.Errorf("receipt missing secret_exposure count: %s", receiptOut)
	}
	cardOut, _, _ := capture(t, []string{"card", "--transcript", fixture, "--sha", sha, "--key", key, "--secrets"})
	if !strings.Contains(cardOut, "#### Secret exposure") {
		t.Errorf("card missing secret exposure section:\n%s", cardOut)
	}
}

func TestExistingCheckJSONUnchangedShape(t *testing.T) {
	out, _, _ := capture(t, []string{"check", "--transcript", filepath.Join("..", "..", "testdata", "stale.jsonl"), "--json"})
	if strings.Contains(out, "secret_findings") {
		t.Errorf("secret_findings should be omitted when empty:\n%s", out)
	}
}

func TestSecretsScrubDoesNotCorruptTemplateTextOrRevealEnvValue(t *testing.T) {
	tmp := t.TempDir()
	key := filepath.Join(tmp, "key")
	sha := "ad16cef14bb323fd7bc3a4e5d01d9bc94dcb502c"
	transcript := filepath.Join(tmp, "session.jsonl")
	synthToken := strings.Join([]string{"gh", "p_", strings.Repeat("z", 36)}, "")
	lines := []string{
		`{"type":"assistant","sessionId":"s1","message":{"role":"assistant","content":[{"type":"tool_use","id":"r1","name":"Read","input":{"file_path":"/app/.env"}}]}}`,
		`{"type":"user","sessionId":"s1","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"r1","content":"DB_PASS=pass\nOTHER=runs\n"}]}}`,
		`{"type":"assistant","sessionId":"s1","message":{"role":"assistant","content":[{"type":"tool_use","id":"t1","name":"Bash","input":{"command":"TOKEN=` + synthToken + ` pytest -q"}}]}}`,
		`{"type":"user","sessionId":"s1","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":"=== 3 passed in 0.1s ===\nExit code 0"}]}}`,
		`{"type":"assistant","sessionId":"s1","message":{"role":"assistant","content":[{"type":"text","text":"All tests pass."}]}}`,
	}
	if err := os.WriteFile(transcript, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cardOut, errOut, code := capture(t, []string{"card", "--transcript", transcript, "--sha", sha, "--key", key, "--secrets"})
	if code != 0 {
		t.Fatalf("card exit %d: %s", code, errOut)
	}
	for _, want := range []string{"Test-pass claims: **1**", "Test runs: **1**", "| 1 | pass |"} {
		if !strings.Contains(cardOut, want) {
			t.Errorf("card corrupted fixed template text, missing %q:\n%s", want, cardOut)
		}
	}
	if strings.Contains(cardOut, "<SECRET:redacted>") {
		t.Errorf("card leaked/corrupted fixed text with <SECRET:redacted>:\n%s", cardOut)
	}
	if strings.Contains(cardOut, synthToken) {
		t.Errorf("card leaked raw token")
	}

	cardFile := filepath.Join(tmp, "card.md")
	if err := os.WriteFile(cardFile, []byte(cardOut), 0o600); err != nil {
		t.Fatal(err)
	}
	vOut, vErr, vCode := capture(t, []string{"verify", "--receipt", cardFile, "--sha", sha})
	if vCode != 0 {
		t.Fatalf("verify on card failed (code %d): %s %s", vCode, vOut, vErr)
	}

	jsonOut, _, _ := capture(t, []string{"check", "--transcript", transcript, "--json", "--secrets"})
	if !strings.Contains(jsonOut, `"status": "pass"`) {
		t.Errorf("check --json corrupted status enum:\n%s", jsonOut)
	}
	if strings.Contains(jsonOut, synthToken) {
		t.Errorf("check --json leaked raw token in command field:\n%s", jsonOut)
	}

	plainOut, _, _ := capture(t, []string{"check", "--transcript", transcript, "--secrets"})
	if !strings.Contains(plainOut, "claims that tests pass: 1") {
		t.Errorf("check plain text corrupted template:\n%s", plainOut)
	}

	recFile := filepath.Join(tmp, "receipt.json")
	_, rErr, rCode := capture(t, []string{"receipt", "--transcript", transcript, "--sha", sha, "--key", key, "--out", recFile, "--secrets"})
	if rCode != 0 {
		t.Fatalf("receipt --out failed (code %d): %s", rCode, rErr)
	}
}
