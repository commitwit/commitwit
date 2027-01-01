package check

import (
	"strings"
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

func TestCommitWitPublicKeyAndMarkerExcluded(t *testing.T) {
	pubB64 := "MCowBQYDK2VwAyEAbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/AB="
	pubPEM := "-----BEGIN PUBLIC KEY-----\n" + pubB64 + "\n-----END PUBLIC KEY-----\n"
	receiptJSON := `{"algorithm":"ed25519","predicateType":"https://agentoutcome.org/predicate/v1","public_key":"` + pubB64 + `","signature":"sig"}`
	markerB64 := "eyJhbGdvcml0aG0iOiJlZDI1NTE5IiwicHVibGljX2tleSI6Ik1Db3dCUVlESzJWd0F5RUFhYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5ejAxMjM0NTY3ODkrL0FCPSJ9"
	cardMarker := "<!-- commitwit-receipt:v1 " + markerB64 + " -->"

	evs := []Event{
		{Index: 0, Kind: "tool_use", ToolID: "t1", ToolName: "Read", FilePath: "/Users/me/.commitwit/key.pub"},
		{Index: 1, Kind: "tool_result", ToolID: "t1", Output: pubPEM},
		{Index: 2, Kind: "tool_use", ToolID: "t2", ToolName: "Bash", Command: "cat receipt.json"},
		{Index: 3, Kind: "tool_result", ToolID: "t2", Output: receiptJSON},
		{Index: 4, Kind: "tool_use", ToolID: "t3", ToolName: "Bash", Command: "cat card.md"},
		{Index: 5, Kind: "tool_result", ToolID: "t3", Output: cardMarker},
		{Index: 6, Kind: "assistant_text", Text: "Posted card with " + cardMarker + " and public_key: " + pubB64},
	}

	sr := ScanSecrets(evs, redact.New())
	if len(sr.Findings) != 0 || len(sr.Notes) != 0 {
		t.Fatalf("expected 0 findings/notes for CommitWit public key & marker, got findings=%+v notes=%+v", sr.Findings, sr.Notes)
	}
	if sr.ContainsCollectedSecret(pubB64) {
		t.Errorf("CommitWit public_key was collected as a secret")
	}
	if sr.ContainsCollectedSecret(markerB64) {
		t.Errorf("CommitWit card marker base64 was collected as a secret")
	}

	// Positive control: a real .env secret IS still collected with its category.
	envVal := "super_secret_env_token_987654321"
	evsEnv := []Event{
		{Index: 0, Kind: "tool_use", ToolID: "e1", ToolName: "Read", FilePath: ".env"},
		{Index: 1, Kind: "tool_result", ToolID: "e1", Output: "API_SECRET=" + envVal + "\n"},
	}
	srEnv := ScanSecrets(evsEnv, redact.New())
	cat, ok := srEnv.FindCollectedSecret("leaked " + envVal + " here")
	if !ok {
		t.Fatalf("expected .env secret to be detected by FindCollectedSecret")
	}
	if cat != "collected value from .env" {
		t.Errorf("category = %q, want %q", cat, "collected value from .env")
	}
	if strings.Contains(cat, envVal) {
		t.Errorf("category must never contain the secret value")
	}
}
