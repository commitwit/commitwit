package receipt

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/commitwit/commitwit/internal/check"
)

func TestCanonicalJSONDeterministic(t *testing.T) {
	a := map[string]any{
		"z": 1,
		"a": map[string]any{"b": true, "a": "x"},
		"m": []any{map[string]any{"k2": 2, "k1": 1}},
	}
	b := map[string]any{
		"m": []any{map[string]any{"k1": 1, "k2": 2}},
		"a": map[string]any{"a": "x", "b": true},
		"z": 1,
	}
	ca, err := CanonicalJSON(a)
	if err != nil {
		t.Fatal(err)
	}
	cb, err := CanonicalJSON(b)
	if err != nil {
		t.Fatal(err)
	}
	if string(ca) != string(cb) {
		t.Fatalf("canonical mismatch:\n%s\n%s", ca, cb)
	}
	want := `{"a":{"a":"x","b":true},"m":[{"k1":1,"k2":2}],"z":1}`
	if string(ca) != want {
		t.Fatalf("got %s, want %s", ca, want)
	}
}

func TestKeyGenerationPermissionsAndReuse(t *testing.T) {
	dir := t.TempDir()
	kp := filepath.Join(dir, ".commitwit", "key")

	pub1, priv1, err := LoadOrCreateKey(kp)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(kp)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("private key mode = %o, want 0600", perm)
	}
	pubPath := kp + ".pub"
	if _, err := os.Stat(pubPath); err != nil {
		t.Fatalf("expected public key at %s: %v", pubPath, err)
	}
	loadedPub, err := LoadPublicKey(pubPath)
	if err != nil {
		t.Fatal(err)
	}
	if !pub1.Equal(loadedPub) {
		t.Fatal("loaded public key differs from generated key")
	}

	pub2, priv2, err := LoadOrCreateKey(kp)
	if err != nil {
		t.Fatal(err)
	}
	if !pub1.Equal(pub2) || !priv1.Equal(priv2) {
		t.Fatal("second LoadOrCreateKey did not reuse existing key")
	}
}

func TestBuildAllowlistSignVerifyAndTamper(t *testing.T) {
	evs := []check.Event{
		{Index: 0, Kind: "tool_use", ToolID: "t1", ToolName: "Bash", Command: "pytest -k secret_internal_cmd", Timestamp: "2026-12-29T10:00:00Z"},
		{Index: 1, Kind: "tool_result", ToolID: "t1", Output: "3 passed in 0.1s", Timestamp: "2026-12-29T10:00:05Z"},
		{Index: 2, Kind: "tool_use", ToolID: "t2", ToolName: "Edit", FilePath: "/Users/kareem/private/auth.go", Timestamp: "2026-12-29T10:01:00Z"},
		{Index: 3, Kind: "assistant_text", Text: "All tests pass now!", Timestamp: "2026-12-29T10:02:00Z"},
	}
	rep := check.Analyze(evs, "sess-secret-id", nil)
	sha := "601acc132e27b5f8499e8db1ba4957bdbdfb7375"

	p, err := Build(BuildInput{
		Report:          rep,
		Events:          evs,
		TranscriptBytes: []byte("raw transcript bytes"),
		CommitSHA:       sha,
		ToolVersion:     "0.0.1-dev",
		Now:             time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatal(err)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, raw, err := Sign(p, pub, priv)
	if err != nil {
		t.Fatal(err)
	}

	// Allowlist check: no free text, commands, outputs, session IDs, or clear-text file paths.
	s := string(raw)
	for _, forbidden := range []string{
		"secret_internal_cmd",
		"pytest",
		"3 passed",
		"/Users/kareem",
		"auth.go",
		"All tests pass",
		"sess-secret-id",
	} {
		if strings.Contains(s, forbidden) {
			t.Fatalf("receipt leaked forbidden string %q: %s", forbidden, s)
		}
	}
	if !strings.Contains(s, PredicateType) {
		t.Fatalf("receipt missing predicateType %s", PredicateType)
	}
	if len(p.FilePathHashes) != 1 || len(p.FilePathHashes[0]) != 64 {
		t.Fatalf("expected 1 sha256 file path hash, got %v", p.FilePathHashes)
	}
	if p.Counts.Findings != 1 || p.Counts.FindingsByCheck["stale_pass"] != 1 {
		t.Fatalf("unexpected finding counts: %+v", p.Counts)
	}

	// Valid verification
	if _, err := Verify(raw, sha, nil); err != nil {
		t.Fatalf("Verify failed on valid receipt: %v", err)
	}
	if _, err := Verify(raw, sha, pub); err != nil {
		t.Fatalf("Verify with pinned pubkey failed: %v", err)
	}

	// Wrong SHA fails
	if _, err := Verify(raw, "0000000000000000000000000000000000000000", nil); err == nil {
		t.Fatal("expected Verify to fail on SHA mismatch")
	}

	// Tampering with payload fails
	tampered := strings.Replace(s, `"stale_pass":1`, `"stale_pass":0`, 1)
	if tampered == s {
		t.Fatal("tamper setup failed")
	}
	if _, err := Verify([]byte(tampered), sha, nil); err == nil {
		t.Fatal("expected Verify to fail on tampered payload")
	}

	// Tampering with commit_sha fails
	tamperedSHA := strings.Replace(s, sha, "1111111111111111111111111111111111111111", 1)
	if _, err := Verify([]byte(tamperedSHA), "1111111111111111111111111111111111111111", nil); err == nil {
		t.Fatal("expected Verify to fail on tampered commit_sha")
	}

	// Wrong pinned public key fails
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := Verify(raw, sha, otherPub); err == nil {
		t.Fatal("expected Verify to fail with mismatched pinned pubkey")
	}
}

func TestSecretsScannerAndRefusal(t *testing.T) {
	cases := []struct {
		name  string
		input string
	}{
		{"aws", "AKIAIOSFODNN7EXAMPLE"},
		{"ghp", "ghp_1234567890abcdefghijklmnopqrstuvwxyzABCD"},
		{"gho", "gho_1234567890abcdefghijklmnopqrstuvwxyzABCD"},
		{"github_pat", "github_pat_11ABCDEFG0123456789abcdefg"},
		{"slack", "xoxb-123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx"},
		{"pem", "-----BEGIN RSA PRIVATE KEY-----"},
		{"generic_key", "key=aB3dE6gH9jK2mN5pQ8sT1vW4xZ7"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hits := ScanSecrets(tc.input)
			if len(hits) == 0 {
				t.Fatalf("expected ScanSecrets to match %q", tc.input)
			}
		})
	}

	// Refuse to emit if a secret somehow enters a field (e.g. ToolVersion)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	p := Payload{
		SchemaVersion:    SchemaVersion,
		PredicateType:    PredicateType,
		CommitSHA:        "601acc132e27b5f8499e8db1ba4957bdbdfb7375",
		ToolVersion:      "ghp_1234567890abcdefghijklmnopqrstuvwxyzABCD",
		TranscriptSHA256: strings.Repeat("a", 64),
		Runs:             []RunRecord{},
		FilePathHashes:   []string{},
	}
	if _, _, err := Sign(p, pub, priv); err == nil {
		t.Fatal("expected Sign to refuse emitting receipt containing a secret")
	}

	// Verify RedactSecrets keeps only first 4 chars + …
	redacted := RedactSecrets("leaked ghp_1234567890abcdefghijklmnopqrstuvwxyzABCD and AKIAIOSFODNN7EXAMPLE")
	if strings.Contains(redacted, "123456") || strings.Contains(redacted, "IOSF") {
		t.Fatalf("secret not redacted: %s", redacted)
	}
	if !strings.Contains(redacted, "ghp_…") || !strings.Contains(redacted, "AKIA…") {
		t.Fatalf("expected 4-char prefix + ellipsis, got: %s", redacted)
	}

	// Ensure normal JSON envelope with public_key does not trigger false positive
	var env Envelope
	env.PublicKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	b, _ := json.Marshal(env)
	if hits := ScanSecrets(string(b)); len(hits) != 0 {
		t.Fatalf("false positive on normal envelope: %v", hits)
	}
}
