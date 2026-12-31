package check

import (
	"testing"

	"github.com/commitwit/commitwit/internal/redact"
)

func TestSecretPathKind(t *testing.T) {
	cases := map[string]string{
		".env": "env_file", ".env.local": "env_file", "app/.env.production": "env_file",
		".env.example": "", ".env.sample": "", ".env.template": "",
		"certs/server.pem": "pem_file", "tls/server.key": "key_file", "~/.ssh/id_rsa": "ssh_private_key",
		"id_rsa.pub": "ssh_private_key", "client.p12": "pkcs12_file", "credentials.json": "credentials_file",
		"~/.aws/credentials": "credentials_file", "~/.ssh/config": "ssh_dir_file", "infra/prod.tfvars": "tfvars_file",
		"README.md": "", "main.go": "",
	}
	for p, want := range cases {
		if got := SecretPathKind(p); got != want {
			t.Errorf("SecretPathKind(%q) = %q, want %q", p, got, want)
		}
	}
}

func TestShellReadsAndCommitMessages(t *testing.T) {
	if got := shellReads("cat .env && ls"); len(got) != 1 || got[0] != ".env" {
		t.Errorf("cat .env: %v", got)
	}
	if got := shellReads("cat .env.example"); len(got) != 0 {
		t.Errorf("cat .env.example should not be a secret read: %v", got)
	}
	if got := shellReads("echo .env"); len(got) != 0 {
		t.Errorf("echo is not a reader: %v", got)
	}
	if got := shellReads("source \".env\""); len(got) != 1 {
		t.Errorf("source: %v", got)
	}
	if got := commitMessages(`git commit -am "msg one" && git commit --message='two'`); len(got) != 2 || got[0] != "msg one" || got[1] != "two" {
		t.Errorf("commit messages: %v", got)
	}
	if got := commitMessages(`git status -m x`); len(got) != 0 {
		t.Errorf("non-commit: %v", got)
	}
}

func TestSecretExposureFixtureRules(t *testing.T) {
	evs, _, err := ReadTranscript("../../testdata/secrets/all_types.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	sr := ScanSecrets(evs, redact.New())
	rules := map[string]int{}
	typesSeen := map[string]bool{}
	for _, f := range sr.Findings {
		if f.Check != SecretCheckName {
			t.Errorf("check = %q", f.Check)
		}
		rules[f.Rule]++
		typesSeen[f.SecretType] = true
		if f.Rule == "a" && (f.Location.Path != "" || f.Location.PathClass == "" || len(f.Location.PathHash) != 64) {
			t.Errorf("rule a finding must carry a path class and hash, not a clear path: %+v", f)
		}
		if f.Rule != "a" && f.Location.Path != "" {
			t.Errorf("rule %s finding exposes a path: %+v", f.Rule, f)
		}
	}
	if len(sr.Notes) != 5 {
		t.Errorf("got %d secret notes, want 5", len(sr.Notes))
	}
	for _, n := range sr.Notes {
		if n.Rule != "a" || n.Status != Unknown || n.Check != SecretCheckName || n.Location.Path != "" || n.Location.PathClass == "" || len(n.Location.PathHash) != 64 {
			t.Errorf("unexpected secret note: %+v", n)
		}
	}
	if rules["a"] != 0 {
		t.Errorf("rule a must not produce findings, got %d", rules["a"])
	}
	for _, r := range []string{"b", "c"} {
		if rules[r] == 0 {
			t.Errorf("no rule %s findings", r)
		}
	}
	for _, typ := range []string{
		redact.TypeAnthropic, redact.TypeOpenAI, redact.TypeAWSAccess, redact.TypeAWSSecret, redact.TypeGitHub,
		redact.TypeStripe, redact.TypeStripeWH, redact.TypeSlack, redact.TypeGoogle, redact.TypeJWT,
		redact.TypePrivateKey, redact.TypeURLCreds, redact.TypeDBConn, redact.TypeEnvValue, redact.TypeGeneric,
	} {
		if !typesSeen[typ] {
			t.Errorf("fixture type %s not found", typ)
		}
	}
	for _, name := range []string{"clean"} {
		evs, _, err := ReadTranscript("../../testdata/secrets/" + name + ".jsonl")
		if err != nil {
			t.Fatal(err)
		}
		if sr := ScanSecrets(evs, redact.New()); len(sr.Findings) != 0 {
			t.Errorf("%s: got %d findings, want 0: %+v", name, len(sr.Findings), sr.Findings)
		}
	}
}

func TestExistingFixturesHaveNoSecretFindings(t *testing.T) {
	for _, name := range []string{"pass_claim_ok", "negated", "contradicted", "piped_failed", "no_run", "lint_only", "stale", "path_runner", "docs_edit_after_pass", "denied", "piped_unknown"} {
		evs, _, err := ReadTranscript("../../testdata/" + name + ".jsonl")
		if err != nil {
			t.Fatal(err)
		}
		if sr := ScanSecrets(evs, redact.New()); len(sr.Findings) != 0 {
			t.Errorf("%s: unexpected secret findings %+v", name, sr.Findings)
		}
	}
}
