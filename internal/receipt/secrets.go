package receipt

import (
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/commitwit/commitwit/internal/redact"
)

type secretRule struct {
	name string
	re   *regexp.Regexp
}

var fixedSecretRules = []secretRule{
	{name: "aws_access_key", re: regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)},
	{name: "github_token", re: regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9_]{36,}|github_pat_[A-Za-z0-9_]{22,})\b`)},
	{name: "slack_token", re: regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`)},
	{name: "private_key_header", re: regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)},
}

// genericKVRe matches key=<value> style assignments where the value looks like
// a high-entropy secret. It requires '=' (not JSON ':') so schema keys such as
// "public_key":"..." are not misclassified.
var genericKVRe = regexp.MustCompile(`(?i)\b(?:api[_-]?key|secret|token|password|key)=['"]?([A-Za-z0-9/+=_-]{16,})['"]?`)

// ScanSecrets inspects s for common secret patterns and returns the names of
// any rules that matched.
func ScanSecrets(s string) []string {
	var hits []string
	seen := map[string]bool{}
	for _, m := range redact.Find(s, false) {
		if sharedSecretTypes[m.Type] && !seen[m.Type] {
			seen[m.Type] = true
			hits = append(hits, m.Type)
		}
	}
	for _, r := range fixedSecretRules {
		if r.re.MatchString(s) && !seen[r.name] {
			seen[r.name] = true
			hits = append(hits, r.name)
		}
	}
	for _, m := range genericKVRe.FindAllStringSubmatch(s, -1) {
		if len(m) >= 2 && shannonEntropy(m[1]) >= 3.5 {
			if !seen["generic_high_entropy_key"] {
				seen["generic_high_entropy_key"] = true
				hits = append(hits, "generic_high_entropy_key")
			}
			break
		}
	}
	return hits
}

// RedactSecrets replaces any secret-like string in s with its first 4 runes
// followed by "…" (U+2026).
// RedactSecrets replaces any secret-like string in s with its first 4 runes
// followed by "…" (U+2026). It covers the original patterns plus the specific
// patterns of the shared redactor (internal/redact).
func RedactSecrets(s string) string {
	out := redactSharedPrefix(s)
	for _, r := range fixedSecretRules {
		out = r.re.ReplaceAllStringFunc(out, prefix4)
	}
	out = genericKVRe.ReplaceAllStringFunc(out, func(match string) string {
		sub := genericKVRe.FindStringSubmatchIndex(match)
		if len(sub) < 4 {
			return match
		}
		val := match[sub[2]:sub[3]]
		if shannonEntropy(val) < 3.5 {
			return match
		}
		return match[:sub[2]] + prefix4(val) + match[sub[3]:]
	})
	return out
}

// redactSharedPrefix applies the original prefix redaction, extended with the
// shared redactor's specific patterns. Placeholders are mapped back to the
// historical first-4-characters form so existing card output is unchanged.
func redactSharedPrefix(s string) string {
	ms := redact.Find(s, false)
	var b strings.Builder
	pos := 0
	for _, m := range ms {
		if !sharedSecretTypes[m.Type] {
			continue
		}
		b.WriteString(s[pos:m.Start])
		b.WriteString(prefix4(m.Value))
		pos = m.End
	}
	b.WriteString(s[pos:])
	return b.String()
}

func prefix4(tok string) string {
	if utf8.RuneCountInString(tok) <= 4 {
		return tok + "\u2026"
	}
	n := 0
	for i := range tok {
		if n == 4 {
			return tok[:i] + "\u2026"
		}
		n++
	}
	return tok + "\u2026"
}

func shannonEntropy(s string) float64 { return redact.Shannon(s) }

// sharedSecretTypes are the shared-redactor types that the receipt scanner
// treats as secrets. Generic assignment matches are left to genericKVRe so
// receipt fields such as base64 public keys are not misclassified.
var sharedSecretTypes = map[string]bool{
	redact.TypeAnthropic: true, redact.TypeOpenAI: true, redact.TypeAWSAccess: true,
	redact.TypeAWSSecret: true, redact.TypeGitHub: true, redact.TypeStripe: true,
	redact.TypeStripeWH: true, redact.TypeSlack: true, redact.TypeGoogle: true,
	redact.TypeJWT: true, redact.TypePrivateKey: true, redact.TypeURLCreds: true,
	redact.TypeDBConn: true,
}
