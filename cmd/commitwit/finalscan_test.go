package main

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/commitwit/commitwit/internal/card"
	"github.com/commitwit/commitwit/internal/receipt"
	"github.com/commitwit/commitwit/internal/check"
)

const finalTestSHA = "ad16cef14bb323fd7bc3a4e5d01d9bc94dcb502c"

func finalTestTranscript(t *testing.T, collected string, toolOutput bool, command string) string {
	t.Helper()
	if command == "" {
		command = "pytest -q"
	}
	use := map[string]any{"type": "tool_use", "id": "read-1", "name": "Bash", "input": map[string]any{"command": "cat /project/.env"}}
	if toolOutput {
		use = map[string]any{"type": "tool_use", "id": "read-1", "name": "Read", "input": map[string]any{"file_path": "/project/config.txt"}}
	}
	entries := []any{
		map[string]any{"type": "assistant", "sessionId": "synthetic-session", "message": map[string]any{"role": "assistant", "content": []any{use}}},
		map[string]any{"type": "user", "sessionId": "synthetic-session", "message": map[string]any{"role": "user", "content": []any{map[string]any{"type": "tool_result", "tool_use_id": "read-1", "content": collected}}}},
		map[string]any{"type": "assistant", "sessionId": "synthetic-session", "message": map[string]any{"role": "assistant", "content": []any{map[string]any{"type": "tool_use", "id": "run-1", "name": "Bash", "input": map[string]any{"command": command}}}}},
		map[string]any{"type": "user", "sessionId": "synthetic-session", "message": map[string]any{"role": "user", "content": []any{map[string]any{"type": "tool_result", "tool_use_id": "run-1", "content": "Exit code 0"}}}},
		map[string]any{"type": "assistant", "sessionId": "synthetic-session", "message": map[string]any{"role": "assistant", "content": []any{map[string]any{"type": "text", "text": "All tests pass."}}}},
	}
	var lines []string
	for _, e := range entries {
		b, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		lines = append(lines, string(b))
	}
	p := filepath.Join(t.TempDir(), "synthetic.jsonl")
	if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func assertFinalBlocked(t *testing.T, args []string, secret string) {
	t.Helper()
	out, errOut, code := capture(t, args)
	if code != 2 {
		t.Fatalf("%s: exit %d, want 2 (stderr %q)", args[0], code, errOut)
	}
	if out != "" {
		t.Errorf("%s: blocked output wrote %d bytes to stdout", args[0], len(out))
	}
	if !strings.Contains(errOut, "refusing to emit or post output") {
		t.Errorf("%s: missing generic error: %q", args[0], errOut)
	}
	if strings.Contains(out, secret) || strings.Contains(errOut, secret) {
		t.Errorf("%s: secret value appeared in output", args[0])
	}
}

func TestFinalScanBlocksUnlistedFields(t *testing.T) {
	t.Setenv("COMMITWIT_SECRETS", "")
	tmp := t.TempDir()
	key := filepath.Join(tmp, "key")

	// Fake gh: posting must be blocked before any gh invocation.
	bin := filepath.Join(tmp, "bin")
	if err := os.Mkdir(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(tmp, "gh-called")
	if err := os.WriteFile(filepath.Join(bin, "gh"), []byte("#!/bin/sh\ntouch \""+marker+"\"\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	t.Run("renderer emits unlisted field", func(t *testing.T) {
		secret := "quartz-lantern-742"
		p := finalTestTranscript(t, "SERVICE_VALUE="+secret+"\n", false, "")
		a, err := analyze(p, "", true)
		if err != nil {
			t.Fatal(err)
		}
		// Check names and status enums are not scrubbed per field, standing in
		// for a field added by a future change.
		a.rep.Notes = []check.Finding{{Check: "future_" + secret, Detail: "safe"}}
		a.rep.Runs[0].Status = check.Status(secret)
		rep, sf, sn := a.scrubFields(a.rep, a.secrets.Findings, a.secrets.Notes)
		if !strings.Contains(rep.Notes[0].Check, secret) {
			t.Fatal("test setup: expected the unlisted field to retain the value")
		}
		cardOut := card.RenderWithSecrets(rep, sf, nil, sn...)
		js, _ := json.Marshal(checkJSON{Report: rep, SecretFindings: sf, SecretNotes: sn})
		for _, rendered := range []string{cardOut, string(js)} {
			if !strings.Contains(rendered, secret) {
				t.Fatal("test setup: smuggled value missing from rendered output")
			}
			oldErr := os.Stderr
			r, w, _ := os.Pipe()
			os.Stderr = w
			blocked := a.blockUnsafeOutput(rendered)
			w.Close()
			os.Stderr = oldErr
			buf := make([]byte, 1024)
			n, _ := r.Read(buf)
			r.Close()
			if !blocked {
				t.Error("final scan did not block smuggled secret")
			}
			if strings.Contains(string(buf[:n]), secret) {
				t.Error("error message contains secret")
			}
		}
	})

	t.Run("check commands", func(t *testing.T) {
		secret := "exit_code_transcript" // unlisted provenance enum
		p := finalTestTranscript(t, "SERVICE_VALUE="+secret+"\n", false, "")
		assertFinalBlocked(t, []string{"check", "--transcript", p, "--secrets"}, secret)
		assertFinalBlocked(t, []string{"check", "--transcript", p, "--secrets", "--json"}, secret)
	})

	t.Run("card and post", func(t *testing.T) {
		secret := "secret_exposure"
		var p string
		p = finalTestTranscript(t, "SERVICE_VALUE="+secret+"\n", false, "")
		assertFinalBlocked(t, []string{"card", "--transcript", p, "--sha", finalTestSHA, "--key", key, "--secrets"}, secret)
		assertFinalBlocked(t, []string{"card", "--transcript", p, "--sha", finalTestSHA, "--key", key, "--secrets", "--post", "--pr", "7"}, secret)
		if _, err := os.Stat(marker); !os.IsNotExist(err) {
			t.Error("gh was invoked for a blocked card")
		}
	})

	t.Run("supplied receipt embedded as base64", func(t *testing.T) {
		secret := "quartz-lantern-742"
		p := finalTestTranscript(t, "SERVICE_VALUE="+secret+"\n", false, "")
		rf := filepath.Join(tmp, "supplied.json")
		b, _ := json.Marshal(map[string]any{"payload": map[string]any{"future_field": secret}})
		if err := os.WriteFile(rf, b, 0o600); err != nil {
			t.Fatal(err)
		}
		assertFinalBlocked(t, []string{"card", "--transcript", p, "--sha", finalTestSHA, "--key", key, "--receipt", rf, "--secrets"}, secret)
		assertFinalBlocked(t, []string{"card", "--transcript", p, "--sha", finalTestSHA, "--key", key, "--receipt", rf, "--secrets", "--post", "--pr", "7"}, secret)
		if _, err := os.Stat(marker); !os.IsNotExist(err) {
			t.Error("gh was invoked for a blocked card")
		}
	})

	t.Run("receipt stdout and file", func(t *testing.T) {
		secret := "transcript_sha256"
		p := finalTestTranscript(t, "SERVICE_VALUE="+secret+"\n", false, "")
		assertFinalBlocked(t, []string{"receipt", "--transcript", p, "--sha", finalTestSHA, "--key", key, "--secrets"}, secret)
		dest := filepath.Join(tmp, "blocked-receipt.json")
		assertFinalBlocked(t, []string{"receipt", "--transcript", p, "--sha", finalTestSHA, "--key", key, "--out", dest, "--secrets"}, secret)
		if _, err := os.Stat(dest); !os.IsNotExist(err) {
			t.Error("blocked receipt was written to a file")
		}
	})

	t.Run("escaped JSON and threshold", func(t *testing.T) {
		// A private-key value contains newlines and is escaped in JSON.
		pk := strings.Join([]string{"-----BEGIN ", "PRIVATE KEY-----\n", "syntheticPrivateMaterial\n", "-----END ", "PRIVATE KEY-----"}, "")
		p := finalTestTranscript(t, pk, true, "")
		a, err := analyze(p, "", true)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(map[string]string{"future": pk})
		if strings.Contains(string(b), pk) {
			t.Fatal("test setup: expected JSON escaping")
		}
		oldErr := os.Stderr
		null, _ := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
		os.Stderr = null
		defer func() { os.Stderr = oldErr; null.Close() }()
		if !a.blockUnsafeOutput(string(b)) {
			t.Error("escaped secret in JSON was not blocked")
		}

		for _, n := range []int{7, 8} {
			v := strings.Repeat("Q", n-1) + "z"
			p := finalTestTranscript(t, "SERVICE_VALUE="+v+"\n", false, "")
			a, err := analyze(p, "", true)
			if err != nil {
				t.Fatal(err)
			}
			if got := a.scrub(v); strings.Contains(got, v) {
				t.Fatalf("test setup: %d-byte value was not collected", n)
			}
			if got := a.secrets.ContainsCollectedSecret("prefix " + v + " suffix"); got != (n >= 8) {
				t.Errorf("%d-byte value: final scan = %v", n, got)
			}
		}
	})
}

func TestFinalScanShortPassScrubbedOnlyInFields(t *testing.T) {
	t.Setenv("COMMITWIT_SECRETS", "")
	tmp := t.TempDir()
	short := "pass"
	p := finalTestTranscript(t, "https://alice:"+short+"@db.internal.test/app", true, "pytest -q -k "+short)
	a, err := analyze(p, "", true)
	if err != nil {
		t.Fatal(err)
	}
	if got := a.scrub(short); got == short {
		t.Fatal("test setup: short value was not collected")
	}
	if a.secrets.ContainsCollectedSecret("Test-pass claims: **1**; pass") {
		t.Error("short value must be exempt from final scan")
	}

	cardOut, errOut, code := capture(t, []string{"card", "--transcript", p, "--sha", finalTestSHA, "--key", filepath.Join(tmp, "key"), "--secrets"})
	if code != 0 {
		t.Fatalf("card exit %d: %s", code, errOut)
	}
	for _, want := range []string{"Test-pass claims: **1**", "| 1 | pass |"} {
		if !strings.Contains(cardOut, want) {
			t.Errorf("card missing fixed text %q:\n%s", want, cardOut)
		}
	}
	js, errOut, code := capture(t, []string{"check", "--transcript", p, "--secrets", "--json"})
	// Exit 1 reports the secret-exposure finding; the output was still emitted.
	if code != 1 {
		t.Fatalf("check exit %d: %s", code, errOut)
	}
	var rep check.Report
	if err := json.Unmarshal([]byte(js), &rep); err != nil {
		t.Fatal(err)
	}
	if len(rep.Runs) != 1 || rep.Runs[0].Status != check.Pass {
		t.Fatalf("unexpected runs: %+v", rep.Runs)
	}
	if strings.Contains(rep.Runs[0].Command, short) || !strings.Contains(rep.Runs[0].Command, "<SECRET:") {
		t.Errorf("short value was not scrubbed from command: %q", rep.Runs[0].Command)
	}
	if len(rep.Claims) != 1 || rep.Claims[0].Text != "All tests <SECRET:redacted>" {
		t.Errorf("claim text not scrubbed as expected: %+v", rep.Claims)
	}
	if _, errOut, code := capture(t, []string{"receipt", "--transcript", p, "--sha", finalTestSHA, "--key", filepath.Join(tmp, "key"), "--secrets"}); code != 0 {
		t.Fatalf("receipt exit %d: %s", code, errOut)
	}

	// Fixed finding/note details retain the word "pass".
	rep2 := a.rep
	rep2.Findings = []check.Finding{
		{Check: "claim_no_run", Detail: "tests claimed to pass, but no test run is recorded before the claim"},
		{Check: "claim_contradicted", Detail: "tests claimed to pass, but the last test run failed"},
		{Check: "stale_pass", Detail: "files edited after the last passing run"},
	}
	rep2.Notes = []check.Finding{{Check: "claim_unknown", Detail: "tests claimed to pass, but the last test run's status is unknown: no result recorded"}}
	got, _, _ := a.scrubFields(rep2, nil, nil)
	for i := range rep2.Findings {
		if got.Findings[i].Detail != rep2.Findings[i].Detail {
			t.Errorf("fixed finding corrupted: %q", got.Findings[i].Detail)
		}
	}
	if got.Notes[0].Detail != rep2.Notes[0].Detail {
		t.Errorf("fixed note corrupted: %q", got.Notes[0].Detail)
	}
}

func TestScrubFieldsDynamicReasonsDetailsAndRunIDs(t *testing.T) {
	secret := "quartz-lantern-742"
	p := finalTestTranscript(t, "SERVICE_VALUE="+secret+"\nSERVICE_SHORT=pass\n", false, "")
	a, err := analyze(p, "", true)
	if err != nil {
		t.Fatal(err)
	}
	rep := a.rep
	rep.Runs = append([]check.Run(nil), a.rep.Runs...)
	rep.Runs[0].Reason = "runner stopped: " + secret
	rep.Findings = []check.Finding{{Check: "claim_contradicted", RunID: secret, Detail: "command was pytest " + secret}}
	rep.Notes = []check.Finding{
		{Check: "claim_unknown", RunID: secret, Detail: "tests claimed to pass, but the last test run's status is unknown: " + secret},
		{Check: "future_note", Detail: "evidence from " + secret},
	}
	got, _, _ := a.scrubFields(rep, nil, nil)
	b, _ := json.Marshal(got)
	if strings.Contains(string(b), secret) {
		t.Errorf("dynamic fields still contain secret: %s", b)
	}
	if !strings.HasPrefix(got.Notes[0].Detail, "tests claimed to pass, but the last test run's status is unknown: ") {
		t.Errorf("fixed note prefix changed: %q", got.Notes[0].Detail)
	}
	if rep.Runs[0].Reason != "runner stopped: "+secret {
		t.Error("scrubFields mutated the original report")
	}
}

func TestFinalScanNormalSecretsOutputUnchanged(t *testing.T) {
	t.Setenv("COMMITWIT_SECRETS", "")
	secret := "quartz-lantern-742"
	p := finalTestTranscript(t, "SERVICE_VALUE="+secret+"\n", false, "SERVICE_VALUE="+secret+" pytest -q")
	a, err := analyze(p, "", true)
	if err != nil {
		t.Fatal(err)
	}
	wantRep, wantSF, wantSN := a.scrubFields(a.rep, a.secrets.Findings, a.secrets.Notes)

	js, errOut, code := capture(t, []string{"check", "--transcript", p, "--secrets", "--json"})
	if code != 1 {
		t.Fatalf("check JSON exit %d, want 1 (secret finding): %s", code, errOut)
	}
	var want strings.Builder
	enc := json.NewEncoder(&want)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	_ = enc.Encode(checkJSON{Report: wantRep, Findings: findingsJSON(wantRep.Findings), Notes: findingsJSON(wantRep.Notes), SecretFindings: wantSF, SecretNotes: wantSN})
	if js != want.String() || errOut != "" {
		t.Errorf("normal JSON output changed:\n%s\nwant:\n%s\nstderr: %s", js, want.String(), errOut)
	}
	if strings.Contains(js, secret) || !strings.Contains(js, "<SECRET:env_value#") {
		t.Errorf("normal JSON output lacks expected redaction: %s", js)
	}

	plain, errOut, code := capture(t, []string{"check", "--transcript", p, "--secrets"})
	if code != 1 || errOut != "" || strings.Contains(plain, secret) {
		t.Fatalf("plain check exit %d: %s\n%s", code, errOut, plain)
	}
	if !strings.HasPrefix(plain, "test runs: 1, file edits: 0, claims that tests pass: 1, findings: 0, unknown: 1\n  run run-1: pass (exit_code_transcript)\n") {
		t.Errorf("unexpected plain output:\n%s", plain)
	}

	tmp := t.TempDir()
	rf := filepath.Join(tmp, "receipt.json")
	rec, errOut, code := capture(t, []string{"receipt", "--transcript", p, "--sha", finalTestSHA, "--key", filepath.Join(tmp, "key"), "--secrets"})
	if code != 0 || errOut != "" {
		t.Fatalf("receipt exit %d: %s", code, errOut)
	}
	if err := os.WriteFile(rf, []byte(rec), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, errOut, code := capture(t, []string{"verify", "--receipt", rf, "--sha", finalTestSHA}); code != 0 {
		t.Fatalf("receipt verification exit %d: %s", code, errOut)
	}
	md, errOut, code := capture(t, []string{"card", "--transcript", p, "--key", filepath.Join(tmp, "key"), "--receipt", rf, "--secrets"})
	if code != 0 || errOut != "" {
		t.Fatalf("card exit %d: %s", code, errOut)
	}
	expected := card.RenderWithSecrets(wantRep, wantSF, []byte(rec), wantSN...)
	if md != expected {
		t.Errorf("normal card changed:\n%s\nwant:\n%s", md, expected)
	}
}

func TestFinalScanIgnoresOwnPublicKeyAndReportsCategory(t *testing.T) {
	tmp := t.TempDir()
	keyPath := filepath.Join(tmp, "key")
	pub, _, err := receipt.LoadOrCreateKey(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM, err := os.ReadFile(keyPath + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	pubB64 := base64.StdEncoding.EncodeToString(pub)

	// Transcript contains ~/.commitwit/key.pub, receipt JSON with public_key, and a card marker.
	transcript := filepath.Join(tmp, "own_key.jsonl")
	recJSON := `{"algorithm":"ed25519","public_key":"` + pubB64 + `"}`
	marker := "<!-- commitwit-receipt:v1 " + base64.StdEncoding.EncodeToString([]byte(recJSON)) + " -->"
	lines := []string{
		`{"type":"assistant","sessionId":"s","message":{"role":"assistant","content":[{"type":"tool_use","id":"t1","name":"Read","input":{"file_path":"/Users/me/.commitwit/key.pub"}}]}}`,
		`{"type":"user","sessionId":"s","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":` + jsonQuote(string(pubPEM)) + `}]}}`,
		`{"type":"assistant","sessionId":"s","message":{"role":"assistant","content":[{"type":"tool_use","id":"t2","name":"Bash","input":{"command":"commitwit card"}}]}}`,
		`{"type":"user","sessionId":"s","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"t2","content":` + jsonQuote(recJSON + "\n" + marker) + `}]}}`,
	}
	if err := os.WriteFile(transcript, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	md, errOut, code := capture(t, []string{"card", "--transcript", transcript, "--key", keyPath, "--sha", finalTestSHA, "--secrets"})
	if code != 0 || errOut != "" {
		t.Fatalf("card --secrets failed when transcript contained own public key: exit=%d stderr=%q", code, errOut)
	}
	if !strings.Contains(md, "commitwit-receipt:v1") {
		t.Errorf("expected card output with receipt marker, got: %s", md)
	}

	// Category reporting on refusal: prints category, never the secret value.
	envVal := "env_secret_value_for_category_test_99"
	envTranscript := filepath.Join(tmp, "env.jsonl")
	envLines := []string{
		`{"type":"assistant","sessionId":"s","message":{"role":"assistant","content":[{"type":"tool_use","id":"e1","name":"Read","input":{"file_path":".env"}}]}}`,
		`{"type":"user","sessionId":"s","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"e1","content":"TOKEN=` + envVal + `\n"}]}}`,
	}
	if err := os.WriteFile(envTranscript, []byte(strings.Join(envLines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a, err := analyze(envTranscript, "", true)
	if err != nil {
		t.Fatal(err)
	}
	oldErr := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stderr = w
	blocked := a.blockUnsafeOutputKind("card", "rendered card containing "+envVal)
	w.Close()
	os.Stderr = oldErr
	errBytes, _ := io.ReadAll(r)
	r.Close()
	msg := string(errBytes)
	if !blocked {
		t.Fatalf("expected blockUnsafeOutputKind to block leaked .env secret")
	}
	if !strings.Contains(msg, "collected value from .env matched in card output") {
		t.Errorf("stderr = %q, want category 'collected value from .env matched in card output'", msg)
	}
	if strings.Contains(msg, envVal) {
		t.Errorf("stderr leaked secret value: %q", msg)
	}
}

func jsonQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
