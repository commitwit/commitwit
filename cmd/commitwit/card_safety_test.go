package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/commitwit/commitwit/internal/card"
	"github.com/commitwit/commitwit/internal/receipt"
)

type cardFixture struct {
	t          *testing.T
	dir        string
	key        string
	transcript string
	marker     string
}

func newCardFixture(t *testing.T, transcript string) *cardFixture {
	t.Helper()
	t.Setenv("COMMITWIT_SECRETS", "")
	dir := t.TempDir()
	if transcript == "" {
		transcript = finalTestTranscript(t, "ordinary output", true, "")
	}
	f := &cardFixture{t: t, dir: dir, key: filepath.Join(dir, "key"), transcript: transcript, marker: filepath.Join(dir, "gh-called")}
	bin := filepath.Join(dir, "bin")
	if err := os.Mkdir(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\ntouch '" + f.marker + "'\nif [ \"$1\" = api ] && [ \"$2\" = user ]; then echo synthetic-user; fi\nexit 0\n"
	if err := os.WriteFile(filepath.Join(bin, "gh"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	return f
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func (f *cardFixture) receipt() map[string]any {
	f.t.Helper()
	out, errOut, code := capture(f.t, []string{"receipt", "--transcript", f.transcript, "--sha", finalTestSHA, "--key", f.key})
	if code != 0 {
		f.t.Fatalf("receipt exit %d: %s", code, errOut)
	}
	var env map[string]any
	if err := json.Unmarshal([]byte(out), &env); err != nil {
		f.t.Fatal(err)
	}
	return env
}

func (f *cardFixture) save(data []byte) string {
	f.t.Helper()
	p := filepath.Join(f.dir, "supplied.json")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		f.t.Fatal(err)
	}
	return p
}

func (f *cardFixture) card(rf string, extra ...string) (string, string, int) {
	args := []string{"card", "--transcript", f.transcript, "--key", f.key}
	if rf != "" {
		args = append(args, "--receipt", rf)
	} else {
		args = append(args, "--sha", finalTestSHA)
	}
	return capture(f.t, append(args, extra...))
}

func (f *cardFixture) assertRefused(rf, wantErr, secret string, extra ...string) {
	f.t.Helper()
	for _, post := range []bool{false, true} {
		args := append([]string(nil), extra...)
		if post {
			args = append(args, "--post", "--pr", "9")
		}
		out, errOut, code := f.card(rf, args...)
		if code != 2 {
			f.t.Fatalf("post=%v: exit %d, want 2; stderr=%q", post, code, errOut)
		}
		if out != "" {
			f.t.Errorf("post=%v: refused card wrote %d bytes", post, len(out))
		}
		if !strings.Contains(errOut, wantErr) {
			f.t.Errorf("post=%v: stderr %q does not contain %q", post, errOut, wantErr)
		}
		if secret != "" && (strings.Contains(out, secret) || strings.Contains(errOut, secret)) {
			f.t.Errorf("post=%v: secret appeared in output", post)
		}
		if _, err := os.Stat(f.marker); !os.IsNotExist(err) {
			f.t.Error("gh was invoked for a refused card")
		}
	}
}

func (f *cardFixture) resign(env map[string]any) {
	f.t.Helper()
	_, priv, err := receipt.LoadOrCreateKey(f.key)
	if err != nil {
		f.t.Fatal(err)
	}
	var p receipt.Payload
	if err := json.Unmarshal(mustJSON(f.t, env["payload"]), &p); err != nil {
		f.t.Fatal(err)
	}
	canon, err := receipt.CanonicalJSON(p)
	if err != nil {
		f.t.Fatal(err)
	}
	env["signature"] = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, canon))
}

func TestCardRefusesOversizedFinalBody(t *testing.T) {
	f := newCardFixture(t, "")
	var lines []string
	for i := 0; i < 900; i++ {
		id := fmt.Sprintf("synthetic-%d", i)
		lines = append(lines,
			fmt.Sprintf("{\"type\":\"assistant\",\"sessionId\":\"large\",\"message\":{\"content\":[{\"type\":\"tool_use\",\"id\":%q,\"name\":\"Bash\",\"input\":{\"command\":\"pytest -q\"}}]}}", id),
			fmt.Sprintf("{\"type\":\"user\",\"sessionId\":\"large\",\"message\":{\"content\":[{\"type\":\"tool_result\",\"tool_use_id\":%q,\"content\":\"Exit code 0\"}]}}", id))
	}
	p := filepath.Join(f.dir, "large.jsonl")
	if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	original := f.transcript
	f.transcript = p
	f.assertRefused("", "over the limit of 65000 bytes", "")
	f.transcript = original

	env := f.receipt()
	var hashes []string
	for i := 0; i < 1400; i++ {
		hashes = append(hashes, fmt.Sprintf("%064x", i+1))
	}
	env["payload"].(map[string]any)["file_path_hashes"] = hashes
	f.resign(env)
	f.assertRefused(f.save(mustJSON(t, env)), "over the limit of 65000 bytes", "")

	out, errOut, code := f.card("")
	if code != 0 || len(out) == 0 || len(out) > card.MaxCardBytes {
		t.Fatalf("normal card: exit %d, %d bytes, stderr %q", code, len(out), errOut)
	}
}

func TestCardValidatesSuppliedReceipt(t *testing.T) {
	t.Run("valid", func(t *testing.T) {
		f := newCardFixture(t, "")
		rf := f.save(mustJSON(t, f.receipt()))
		out, errOut, code := f.card(rf, "--sha", finalTestSHA)
		if code != 0 {
			t.Fatalf("valid receipt: exit %d: %s", code, errOut)
		}
		if _, found, err := card.ExtractReceipt(out); err != nil || !found {
			t.Fatalf("embedded receipt missing: found=%v err=%v", found, err)
		}
		f.assertRefused(rf, "verification failed", "", "--sha", strings.Repeat("0", 40))
	})

	t.Run("tampered", func(t *testing.T) {
		f := newCardFixture(t, "")
		env := f.receipt()
		env["payload"].(map[string]any)["tool_version"] = "tampered-version"
		f.assertRefused(f.save(mustJSON(t, env)), "verification failed", "")
	})

	t.Run("different signing key", func(t *testing.T) {
		f := newCardFixture(t, "")
		f.receipt()
		out, errOut, code := capture(t, []string{"receipt", "--transcript", f.transcript, "--sha", finalTestSHA, "--key", filepath.Join(f.dir, "other-key")})
		if code != 0 {
			t.Fatalf("receipt exit %d: %s", code, errOut)
		}
		f.assertRefused(f.save([]byte(out)), "verification failed", "")
	})

	t.Run("unknown trailing and duplicate fields", func(t *testing.T) {
		f := newCardFixture(t, "")
		env := f.receipt()
		good := string(mustJSON(t, env))
		env["unexpected"] = "value"
		f.assertRefused(f.save(mustJSON(t, env)), "refusing supplied receipt", "")
		f.assertRefused(f.save([]byte(good+" {}")), "refusing supplied receipt", "")
		dup := "{\"algorithm\":\"ed25519\"," + good[1:]
		f.assertRefused(f.save([]byte(dup)), "duplicate fields", "")
		f.assertRefused(f.save([]byte{}), "refusing supplied receipt", "")
	})

	t.Run("collected value", func(t *testing.T) {
		secret := "quartz-lantern-742"
		p := finalTestTranscript(t, "SERVICE_VALUE="+secret+"\n", false, "")
		f := newCardFixture(t, p)
		env := f.receipt()
		env["payload"].(map[string]any)["tool_version"] = secret
		f.resign(env)
		f.assertRefused(f.save(mustJSON(t, env)), "refusing to emit or post output", secret, "--secrets")
	})

	t.Run("secret pattern", func(t *testing.T) {
		secret := "gh" + "p_" + strings.Repeat("Q7", 18)
		f := newCardFixture(t, "")
		env := f.receipt()
		env["payload"].(map[string]any)["tool_version"] = secret
		f.resign(env)
		f.assertRefused(f.save(mustJSON(t, env)), "it contains a secret value", secret)
	})

	t.Run("missing key is not created", func(t *testing.T) {
		f := newCardFixture(t, "")
		rf := f.save(mustJSON(t, f.receipt()))
		missing := filepath.Join(f.dir, "missing-key")
		f.key = missing
		f.assertRefused(rf, "could not load the signing key", "")
		if _, err := os.Stat(missing); !os.IsNotExist(err) {
			t.Error("verification created a missing key")
		}
	})
}
