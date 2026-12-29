package receipt

import (
	"math"
	"regexp"
	"unicode/utf8"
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
func RedactSecrets(s string) string {
	out := s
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

func shannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	counts := make(map[byte]int, 64)
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	n := float64(len(s))
	var h float64
	for _, c := range counts {
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h
}
