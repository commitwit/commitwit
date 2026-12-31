// Package redact finds secret-shaped strings and replaces them with stable
// placeholders of the form <SECRET:type#n>. It is shared by the
// secret_exposure check and the receipt scanner.
package redact

import (
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"
)

// Secret type names used in placeholders and findings.
const (
	TypeAnthropic  = "anthropic_key"
	TypeOpenAI     = "openai_key"
	TypeAWSAccess  = "aws_access_key"
	TypeAWSSecret  = "aws_secret_key"
	TypeGitHub     = "github_token"
	TypeStripe     = "stripe_key"
	TypeStripeWH   = "stripe_webhook_secret"
	TypeSlack      = "slack_token"
	TypeGoogle     = "google_api_key"
	TypeJWT        = "jwt"
	TypePrivateKey = "private_key"
	TypeURLCreds   = "url_credentials"
	TypeDBConn     = "db_connection_string"
	TypeEnvValue   = "env_value"
	TypeGeneric    = "generic_high_entropy"
)

// Match is one detected secret. Value must never be written to any output.
type Match struct {
	Type  string
	Value string
	Start int
	End   int
}

type rule struct {
	typ string
	re  *regexp.Regexp
	grp int // capture group holding the secret value (0 = whole match)
	ok  func(value string) bool
}

var dbScheme = regexp.MustCompile(`(?i)^(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql|sqlserver|cockroachdb|clickhouse)://`)

var rules = []rule{
	{typ: TypePrivateKey, re: regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)},
	{typ: TypePrivateKey, re: regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)},
	{typ: TypeAnthropic, re: regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_\-]{20,}`)},
	{typ: TypeOpenAI, re: regexp.MustCompile(`\bsk-proj-[A-Za-z0-9_\-]{20,}`)},
	{typ: TypeOpenAI, re: regexp.MustCompile(`\bsk-[A-Za-z0-9]{32,}\b`)},
	{typ: TypeAWSAccess, re: regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)},
	{typ: TypeAWSSecret, re: regexp.MustCompile(`(?i)(?:aws_secret_access_key|aws_secret_key|aws_secret|secret_access_key|secret access key)["']?\s*[:=]\s*["']?([A-Za-z0-9/+]{40})(?:[^A-Za-z0-9/+]|$)`), grp: 1},
	{typ: TypeGitHub, re: regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b`)},
	{typ: TypeStripe, re: regexp.MustCompile(`\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}\b`)},
	{typ: TypeStripeWH, re: regexp.MustCompile(`\bwhsec_[A-Za-z0-9+/=]{16,}`)},
	{typ: TypeSlack, re: regexp.MustCompile(`\bxox[abpr]-[A-Za-z0-9-]{10,}`)},
	{typ: TypeGoogle, re: regexp.MustCompile(`\bAIza[0-9A-Za-z_\-]{35}`)},
	{typ: TypeJWT, re: regexp.MustCompile(`\beyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]*`)},
	{typ: TypeDBConn, re: regexp.MustCompile(`(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql|sqlserver|cockroachdb|clickhouse)://[^\s:/@]+:([^\s/@]+)@`), grp: 1},
	{typ: TypeDBConn, re: regexp.MustCompile(`(?i)\b(?:host|server|dbname|database)\s*=\s*[^\s;]+[^\n]*?\b(?:password|pwd)\s*=\s*['"]?([^\s;'"]+)`), grp: 1},
	{typ: TypeDBConn, re: regexp.MustCompile(`(?i)\b(?:password|pwd)\s*=\s*['"]?([^\s;'"]+)[^\n]*?\b(?:host|server|dbname|database)\s*=`), grp: 1},
	{typ: TypeURLCreds, re: regexp.MustCompile(`\b[a-zA-Z][a-zA-Z0-9+.\-]*://[^\s:/@]+:([^\s/@]+)@`), grp: 1},
	{typ: TypeGeneric, re: regexp.MustCompile(`[=:]\s*["']?([A-Za-z0-9+/_\-]{32,})`), grp: 1, ok: func(v string) bool { return Shannon(v) > 4.0 && mixedClasses(v) }},
}

// envLineRe matches KEY=value lines as found in .env* files.
var envLineRe = regexp.MustCompile(`(?m)^[ \t]*(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_.]*)[ \t]*=[ \t]*['"]?([^\s'"#]+)`)

var trivialEnvValue = regexp.MustCompile(`(?i)^(?:true|false|null|none|nil|yes|no|on|off|localhost|development|production|test|changeme|password|secret|example|placeholder|todo|xxx+|\*+|<[^>]*>|\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|[0-9]+|/[\w./\-]*)$`)

// Find returns non-overlapping secret matches in text, in order of appearance.
// envFile should be true when text is the content of a .env* file, which also
// enables the KEY=value line rule.
func Find(text string, envFile bool) []Match {
	return find(text, envFile, false)
}

func find(text string, envFile, exposure bool) []Match {
	var all []Match
	var filter *exposureFilter
	if exposure {
		filter = newExposureFilter(text)
	}
	for _, r := range rules {
		for _, idx := range r.re.FindAllStringSubmatchIndex(text, -1) {
			s, e := idx[2*r.grp], idx[2*r.grp+1]
			if s < 0 {
				continue
			}
			v := text[s:e]
			if r.ok != nil && !r.ok(v) {
				continue
			}
			if r.typ == TypeURLCreds && dbScheme.MatchString(text[idx[0]:]) {
				continue // reported as db_connection_string instead
			}
			if Allowed(v) || allowedAround(text, idx[0], idx[1]) {
				continue
			}
			m := Match{Type: r.typ, Value: v, Start: s, End: e}
			if filter != nil && filter.exclude(m, idx[0]) {
				continue
			}
			all = append(all, m)
		}
	}
	if envFile {
		for _, idx := range envLineRe.FindAllStringSubmatchIndex(text, -1) {
			s, e := idx[4], idx[5]
			v := text[s:e]
			if len(v) < 6 || trivialEnvValue.MatchString(v) || Allowed(v) || allowedAround(text, idx[0], idx[1]) {
				continue
			}
			m := Match{Type: TypeEnvValue, Value: v, Start: s, End: e}
			if filter != nil && filter.exclude(m, idx[0]) {
				continue
			}
			all = append(all, m)
		}
	}
	// Prefer earlier start, then longer span; drop overlaps.
	sort.SliceStable(all, func(i, j int) bool {
		if all[i].Start != all[j].Start {
			return all[i].Start < all[j].Start
		}
		return all[i].End > all[j].End
	})
	var out []Match
	lastEnd := -1
	for _, m := range all {
		if m.Start < lastEnd {
			continue
		}
		out = append(out, m)
		lastEnd = m.End
	}
	return out
}

const sepChars = " \t\n\"\x27"

func allowedAround(text string, start, end int) bool {
	// A URL whose host is example.com is documentation, not a secret.
	lo := strings.LastIndexAny(text[:start], sepChars) + 1
	hi := end + strings.IndexAny(text[end:]+" ", sepChars)
	return strings.Contains(strings.ToLower(text[lo:hi]), "example.com")
}

// Allowed reports allowlisted fake values: sk-ant-test-..., the AWS
// documentation example key, and anything containing example.com.
func Allowed(v string) bool {
	lv := strings.ToLower(v)
	return strings.HasPrefix(v, "sk-ant-test-") ||
		strings.Contains(v, "AKIAIOSFODNN7EXAMPLE") ||
		strings.Contains(lv, "example.com") ||
		strings.HasPrefix(v, "<SECRET:")
}

// mixedClasses requires at least two of lower-case, upper-case and digits, so
// hex digests and plain identifiers in assignment context are not flagged.
func mixedClasses(s string) bool {
	var lo, up, di bool
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z':
			lo = true
		case c >= 'A' && c <= 'Z':
			up = true
		case c >= '0' && c <= '9':
			di = true
		}
	}
	n := 0
	for _, b := range []bool{lo, up, di} {
		if b {
			n++
		}
	}
	return n >= 2
}

// Shannon returns the Shannon entropy of s in bits per byte.
func Shannon(s string) float64 {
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

// Redactor replaces secrets with <SECRET:type#n> placeholders. Within one
// Redactor, the same value always gets the same n (numbered per type in order
// of first appearance).
type Redactor struct {
	ids   map[string]string
	count map[string]int
}

func New() *Redactor {
	return &Redactor{ids: map[string]string{}, count: map[string]int{}}
}

// Placeholder returns the stable placeholder for a value of the given type.
func (r *Redactor) Placeholder(typ, value string) string {
	k := typ + "\x00" + value
	if p, ok := r.ids[k]; ok {
		return p
	}
	r.count[typ]++
	p := fmt.Sprintf("<SECRET:%s#%d>", typ, r.count[typ])
	r.ids[k] = p
	return p
}

// Redact replaces every secret in text with its placeholder and returns the
// matches found (with values, for internal use only).
func (r *Redactor) Redact(text string, envFile bool) (string, []Match) {
	ms := Find(text, envFile)
	if len(ms) == 0 {
		return text, nil
	}
	var b strings.Builder
	pos := 0
	for _, m := range ms {
		b.WriteString(text[pos:m.Start])
		b.WriteString(r.Placeholder(m.Type, m.Value))
		pos = m.End
	}
	b.WriteString(text[pos:])
	return b.String(), ms
}
