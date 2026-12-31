package redact

import (
	"encoding/base64"
	"math/rand"
	"strings"
	"testing"
)

// Synthetic, pattern-valid values generated from a fixed seed.
var rnd = rand.New(rand.NewSource(20261231))

func rs(n int, alphabet string) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = alphabet[rnd.Intn(len(alphabet))]
	}
	return string(b)
}

const (
	alnum = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
)

func types(ms []Match) []string {
	var out []string
	for _, m := range ms {
		out = append(out, m.Type)
	}
	return out
}

func has(ms []Match, typ string) bool {
	for _, m := range ms {
		if m.Type == typ {
			return true
		}
	}
	return false
}

func TestPatternsPositiveAndNearMiss(t *testing.T) {
	jwt := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256"}`)) + "." +
		base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"synthetic"}`)) + "." + rs(43, alnum)
	cases := []struct {
		name     string
		typ      string
		pos      string
		nearMiss string
		envFile  bool
	}{
		{"anthropic", TypeAnthropic, "key " + "sk-ant-api03-" + rs(40, alnum), "key sk-ant-short", false},
		{"openai", TypeOpenAI, "OPENAI=" + "sk-" + rs(48, alnum), "sk-" + rs(20, alnum), false},
		{"openai_proj", TypeOpenAI, "sk-proj-" + rs(40, alnum), "sk-proj-abc", false},
		{"aws_access", TypeAWSAccess, "id AKIA" + rs(16, upper), "id AKIA" + rs(12, upper), false},
		{"aws_access_asia", TypeAWSAccess, "id ASIA" + rs(16, upper), "id ASIA" + strings.ToLower(rs(16, upper)), false},
		{"aws_secret", TypeAWSSecret, "aws_secret_access_key = " + rs(40, alnum+"/"), "aws_secret_access_key = " + rs(30, alnum), false},
		{"github", TypeGitHub, "ghp_" + rs(36, alnum), "ghp_" + rs(20, alnum), false},
		{"github_pat", TypeGitHub, "github_pat_" + rs(22, alnum) + "_" + rs(30, alnum), "github_pat_short", false},
		{"stripe", TypeStripe, "sk_live_" + rs(24, alnum), "sk_live_short", false},
		{"stripe_webhook", TypeStripeWH, "whsec_" + rs(32, alnum), "whsec_abc", false},
		{"slack", TypeSlack, "xoxb-" + rs(12, "0123456789") + "-" + rs(24, alnum), "xoxb-abc", false},
		{"google", TypeGoogle, "AIza" + rs(35, alnum), "AIza" + rs(20, alnum), false},
		{"jwt", TypeJWT, jwt, "eyJhbGciOiJIUzI1NiJ9.onlyonepart", false},
		{"private_key", TypePrivateKey, "-----BEGIN RSA PRIVATE KEY-----\n" + rs(64, alnum) + "\n-----END RSA PRIVATE KEY-----", "-----BEGIN PUBLIC KEY-----\n" + rs(64, alnum), false},
		{"url_credentials", TypeURLCreds, "https://alice:" + rs(12, alnum) + "@internal.host/x", "https://internal.host/x?user=alice", false},
		{"db_url", TypeDBConn, "postgres://app:" + rs(12, alnum) + "@db.internal:5432/app", "postgres://db.internal:5432/app", false},
		{"db_kv", TypeDBConn, "host=db.internal dbname=app password=" + rs(12, alnum), "host=db.internal dbname=app", false},
		{"env_value", TypeEnvValue, "DB_PASSWORD=" + "envsynth-" + rs(12, alnum) + "\nDEBUG=true\n", "DEBUG=true\nPORT=8080\n", true},
		{"generic", TypeGeneric, "signing = " + rs(40, alnum), "signing = " + strings.Repeat("a", 40), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if ms := Find(tc.pos, tc.envFile); !has(ms, tc.typ) {
				t.Errorf("positive %q: got %v, want %s", tc.pos, types(ms), tc.typ)
			}
			if ms := Find(tc.nearMiss, tc.envFile); has(ms, tc.typ) {
				t.Errorf("near miss %q: got %v, want no %s", tc.nearMiss, types(ms), tc.typ)
			}
		})
	}
}

func TestEnvValueOnlyInEnvFiles(t *testing.T) {
	line := "FEATURE_NAME=synthetic-value-123\n"
	if ms := Find(line, false); has(ms, TypeEnvValue) {
		t.Errorf("env_value matched outside .env content: %v", types(ms))
	}
}

func TestAllowlist(t *testing.T) {
	for _, s := range []string{
		"AKIAIOSFODNN7EXAMPLE",
		"sk-ant-test-" + rs(30, alnum),
		"https://user:pass@example.com/health",
	} {
		if ms := Find(s, true); len(ms) != 0 {
			t.Errorf("allowlisted %q matched %v", s, types(ms))
		}
	}
}

func TestPlaceholderStablePerValue(t *testing.T) {
	r := New()
	a := "ghp_" + rs(36, alnum)
	b := "ghp_" + rs(36, alnum)
	out, _ := r.Redact(a+" "+b+" "+a, false)
	want := "<SECRET:github_token#1> <SECRET:github_token#2> <SECRET:github_token#1>"
	if out != want {
		t.Errorf("got %q, want %q", out, want)
	}
	if strings.Contains(out, a) || strings.Contains(out, b) {
		t.Errorf("value leaked: %q", out)
	}
}

func TestGenericNeedsAssignmentAndEntropy(t *testing.T) {
	v := rs(40, alnum)
	if ms := Find("bare "+v+" token", false); has(ms, TypeGeneric) {
		t.Errorf("generic matched without assignment context")
	}
	if ms := Find("digest="+strings.Repeat("0123456789abcdef", 3), false); has(ms, TypeGeneric) {
		t.Errorf("generic matched a hex digest")
	}
}
