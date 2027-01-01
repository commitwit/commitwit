package main

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/commitwit/commitwit/internal/redact"
)

func TestSecretsOptInDefaultOff(t *testing.T) {
	t.Setenv("COMMITWIT_SECRETS", "")
	tmp := t.TempDir()
	key := filepath.Join(tmp, "key")
	sha := "ad16cef14bb323fd7bc3a4e5d01d9bc94dcb502c"

	cases := []struct {
		name         string
		wantExitCode int
		wantFindings int
	}{
		// all_types.jsonl has a claim_no_run test-claim finding, plus many secrets.
		{name: "all_types.jsonl", wantExitCode: 1, wantFindings: 1},
		// path_reads.jsonl has only rule (a) secret reads, no test-claim findings.
		{name: "path_reads.jsonl", wantExitCode: 0, wantFindings: 0},
	}

	for _, tc := range cases {
		fixture := filepath.Join("..", "..", "testdata", "secrets", tc.name)

		out, errOut, code := capture(t, []string{"check", "--transcript", fixture, "--json"})
		if code != tc.wantExitCode {
			t.Fatalf("%s default check --json exit %d, want %d: %s\n%s", tc.name, code, tc.wantExitCode, errOut, out)
		}
		if strings.Contains(out, "secret_findings") || strings.Contains(out, "secret_notes") {
			t.Errorf("%s default check --json included secret fields:\n%s", tc.name, out)
		}

		plain, _, code := capture(t, []string{"check", "--transcript", fixture})
		if code != tc.wantExitCode {
			t.Fatalf("%s default check exit %d, want %d:\n%s", tc.name, code, tc.wantExitCode, plain)
		}
		if strings.Contains(plain, "secret_exposure") {
			t.Errorf("%s default check included secret output:\n%s", tc.name, plain)
		}

		recOut, errOut, code := capture(t, []string{"receipt", "--transcript", fixture, "--sha", sha, "--key", key})
		if code != 0 {
			t.Fatalf("%s default receipt exit %d: %s", tc.name, code, errOut)
		}
		if strings.Contains(recOut, "secret_exposure") {
			t.Errorf("%s default receipt included secret_exposure:\n%s", tc.name, recOut)
		}

		cardOut, errOut, code := capture(t, []string{"card", "--transcript", fixture, "--sha", sha, "--key", key})
		if code != 0 {
			t.Fatalf("%s default card exit %d: %s", tc.name, code, errOut)
		}
		if strings.Contains(cardOut, "Secret exposure") || strings.Contains(cardOut, "secret_exposure") {
			t.Errorf("%s default card included secret output:\n%s", tc.name, cardOut)
		}
	}
}

func TestSecretsEnvVarAndOverride(t *testing.T) {
	fixture := filepath.Join("..", "..", "testdata", "secrets", "all_types.jsonl")
	t.Setenv("COMMITWIT_SECRETS", "1")

	out, _, code := capture(t, []string{"check", "--transcript", fixture, "--json"})
	if code != 1 {
		t.Fatalf("COMMITWIT_SECRETS=1 check exit %d, want 1", code)
	}
	var parsed struct {
		SecretFindings []map[string]any `json:"secret_findings"`
	}
	if err := json.Unmarshal([]byte(out), &parsed); err != nil {
		t.Fatal(err)
	}
	if len(parsed.SecretFindings) == 0 {
		t.Fatalf("COMMITWIT_SECRETS=1 produced no secret findings")
	}

	// Explicit --secrets=false overrides COMMITWIT_SECRETS=1.
	outOff, _, codeOff := capture(t, []string{"check", "--transcript", fixture, "--json", "--secrets=false"})
	if codeOff != 1 {
		t.Fatalf("--secrets=false override exit %d, want 1 (claim_no_run remains)", codeOff)
	}
	if strings.Contains(outOff, "secret_findings") || strings.Contains(outOff, "secret_notes") {
		t.Errorf("--secrets=false still emitted secret fields:\n%s", outOff)
	}
}

func TestScrubAlwaysOnWhenSecretsOff(t *testing.T) {
	// Build a synthetic key shape at runtime so no secret-shaped literal is committed.
	synth := strings.Join([]string{"gh", "p_", strings.Repeat("a", 36)}, "")
	a := analysis{rd: redact.New()}
	got := a.scrub("leaked=" + synth)
	if strings.Contains(got, synth) || !strings.Contains(got, "<SECRET:github_token#1>") {
		t.Fatalf("scrub failed when secrets check is off: %q", got)
	}
}

func TestVersionOutput(t *testing.T) {
	for _, arg := range []string{"version", "--version"} {
		out, errOut, code := capture(t, []string{arg})
		if code != 0 || errOut != "" {
			t.Fatalf("%s exit %d stderr=%q", arg, code, errOut)
		}
		if !strings.HasPrefix(out, "commitwit "+version+" (") || !strings.Contains(out, commit+")") {
			t.Errorf("%s output = %q, want version %q and commit %q", arg, out, version, commit)
		}
	}
}
