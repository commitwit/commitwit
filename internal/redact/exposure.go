package redact

import (
	"bytes"
	"encoding/base64"
	"regexp"
	"strings"
)

// FindExposure returns the matches used by the secret_exposure check. It omits
// public values and explicit placeholders. Find and Redact remain unchanged so
// that output scrubbing and receipt scanning keep their previous behaviour.
func FindExposure(text string, envFile bool) []Match {
	return find(text, envFile, true)
}

const jwtIOExample = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"

var (
	stripePublishable = regexp.MustCompile("^pk_(?:live|test)_[A-Za-z0-9]{16,}$")
	sriValue          = regexp.MustCompile("^(sha1|sha256|sha384|sha512)-([A-Za-z0-9+/]+={0,2})$")
	dataURI           = regexp.MustCompile("(?i)\\bdata:[a-z0-9.+-]+/[a-z0-9.+-]+(?:;[a-z0-9.+-]+=[a-z0-9.+-]+)*;base64,([A-Za-z0-9+/]+={0,2})")
	goSumPrefix       = regexp.MustCompile("(?:^|[^A-Za-z0-9_./-])h1:$")
	placeholderValue  = regexp.MustCompile("(?i)^(?:changeme|change[-_]me|x{3,}|\\*{3,}|your[-_](?:[a-z0-9]+[-_])*here|your[-_](?:api[-_]?key|key|token|secret|password)|<[a-z_][a-z0-9_ -]*>|\\$\\{[a-z_][a-z0-9_]*\\})$")
	maskedSuffix      = regexp.MustCompile("^[xX][xX_-]*[xX]$")
	localHost         = regexp.MustCompile("(?i)^(?:localhost|127\\.0\\.0\\.1|\\[::1\\])(?::[0-9]{1,5})?")
	wholeDBURL        = regexp.MustCompile("(?i)^[a-z][a-z0-9+.-]*://([^\\s:/@]+):([^\\s/@]+)@")
	kvHost            = regexp.MustCompile("(?i)\\b(?:host|server)\\s*=\\s*['\"]?([^\\s;'\"]+)")
	kvUser            = regexp.MustCompile("(?i)\\b(?:user|username|uid)\\s*=\\s*['\"]?([^\\s;'\"]+)")
)

var digestSizes = map[string]int{"sha1": 20, "sha256": 32, "sha384": 48, "sha512": 64}

func decodeBase64(v string) ([]byte, bool) {
	b, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(v, "="))
	return b, err == nil
}

var providerPrefixes = []string{
	"sk-ant-api03-", "sk-ant-", "sk-proj-", "sk-",
	"AKIA", "ASIA",
	"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_",
	"sk_live_", "sk_test_", "rk_live_", "rk_test_",
	"whsec_", "xoxa-", "xoxb-", "xoxp-", "xoxr-", "AIza",
}

func maskedProviderToken(v string) bool {
	for _, p := range providerPrefixes {
		if strings.HasPrefix(v, p) {
			rest := v[len(p):]
			if len(rest) >= 4 && maskedSuffix.MatchString(rest) &&
				strings.Count(strings.ToLower(rest), "x") >= 4 {
				return true
			}
		}
	}
	return false
}

func publicIntegrity(text string, m Match) bool {
	v := m.Value
	if sm := sriValue.FindStringSubmatch(v); sm != nil {
		b, ok := decodeBase64(sm[2])
		return ok && len(b) == digestSizes[sm[1]]
	}
	prefix := text[:m.Start]
	if strings.HasSuffix(prefix, "h1:") {
		lo := len(prefix) - 4
		if lo < 0 {
			lo = 0
			return goSumPrefix.MatchString(prefix) && isSHA256Base64(v)
		}
		return goSumPrefix.MatchString(prefix[lo:]) && isSHA256Base64(v)
	}
	if m.Type == TypeEnvValue && strings.HasPrefix(v, "h1:") {
		return isSHA256Base64(strings.TrimPrefix(v, "h1:"))
	}
	return false
}

func isSHA256Base64(v string) bool {
	b, ok := decodeBase64(v)
	return ok && len(b) == 32
}

func encodedImage(v string) bool {
	// Ignore trailing partial base64 caused by a missing capture character.
	clean := strings.TrimRight(v, "=")
	if len(clean)%4 == 1 {
		clean = clean[:len(clean)-1]
	}
	b, ok := decodeBase64(clean)
	if !ok {
		return false
	}
	return bytes.HasPrefix(b, []byte("\x89PNG\r\n\x1a\n")) ||
		bytes.HasPrefix(b, []byte("\xff\xd8\xff")) ||
		bytes.HasPrefix(b, []byte("GIF87a")) ||
		bytes.HasPrefix(b, []byte("GIF89a")) ||
		(len(b) >= 12 && string(b[:4]) == "RIFF" && string(b[8:12]) == "WEBP")
}

func noncePlaceholder(v string) bool {
	if v != strings.ToLower(v) {
		return false
	}
	parts := strings.FieldsFunc(v, func(r rune) bool { return r == '-' || r == '_' })
	var nonce, dummy bool
	for _, p := range parts {
		switch p {
		case "nonce", "csrf", "xsrf":
			nonce = true
		case "test", "fake", "dummy", "mock", "placeholder", "example", "sample":
			dummy = true
		case "token", "value", "here", "your":
		default:
			if !predictableSequence(p) {
				return false
			}
		}
	}
	return nonce && dummy
}

func predictableSequence(p string) bool {
	if p == "" {
		return false
	}
	for _, seq := range []string{"0123456789", "1234567890", "0123456789abcdef", "abcdef"} {
		if strings.Contains(strings.Repeat(seq, 1+len(p)/len(seq)), p) {
			return true
		}
	}
	return strings.Trim(p, p[:1]) == "" && p[0] >= '0' && p[0] <= '9' ||
		strings.Trim(p, "x") == ""
}

func isLocalHostValue(h string) bool {
	loc := localHost.FindStringIndex(h)
	if loc == nil {
		return false
	}
	if loc[1] == len(h) {
		return true
	}
	return strings.ContainsRune(" \t\r\n/?#),;'\"<>]}", rune(h[loc[1]]))
}

func fakeDBPassword(user, pass string) bool {
	if pass == "password" || pass == "example" {
		return true
	}
	switch user {
	case "postgres", "mysql", "mariadb", "root", "admin", "mongo", "mongodb", "redis":
		return pass == user
	}
	return false
}

func fakeLocalDBURL(text string, start, s, e int) bool {
	if !dbScheme.MatchString(text[start:]) || e >= len(text) || text[e] != '@' {
		return false
	}
	i := strings.Index(text[start:s], "://")
	if i < 0 || s <= start+i+3 {
		return false
	}
	user := text[start+i+3 : s-1]
	return fakeDBPassword(user, text[s:e]) && isLocalHostValue(text[e+1:])
}

func fakeLocalDBKV(text string, s, e int) bool {
	lo := strings.LastIndexByte(text[:s], '\n') + 1
	hi := len(text)
	if i := strings.IndexByte(text[e:], '\n'); i >= 0 {
		hi = e + i
	}
	line := text[lo:hi]
	hosts := kvHost.FindAllStringSubmatch(line, -1)
	if len(hosts) == 0 {
		return false
	}
	for _, h := range hosts {
		if !isLocalHostValue(h[1]) {
			return false
		}
	}
	pass := text[s:e]
	if fakeDBPassword("", pass) {
		return true
	}
	users := kvUser.FindAllStringSubmatch(line, -1)
	return len(users) == 1 && fakeDBPassword(users[0][1], pass)
}

type exposureFilter struct {
	text      string
	dataSpans [][]int
	jwtSpans  [][]int
}

func newExposureFilter(text string) *exposureFilter {
	f := &exposureFilter{text: text}
	for offset := 0; ; {
		i := strings.Index(text[offset:], jwtIOExample)
		if i < 0 {
			break
		}
		s := offset + i
		e := s + len(jwtIOExample)
		startsClean := s == 0 || !jwtChar(text[s-1])
		endsClean := e == len(text) || !jwtChar(text[e]) ||
			(text[e] == '.' && (e+1 == len(text) || !jwtChar(text[e+1])))
		if startsClean && endsClean {
			f.jwtSpans = append(f.jwtSpans, []int{s, e})
		}
		offset = e
	}
	if strings.Contains(strings.ToLower(text), ";base64,") {
		for _, idx := range dataURI.FindAllStringSubmatchIndex(text, -1) {
			f.dataSpans = append(f.dataSpans, []int{idx[0], idx[2], idx[3]})
		}
	}
	return f
}

func jwtChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.'
}

func (f *exposureFilter) exclude(m Match, matchStart int) bool {
	v := m.Value

	for _, sp := range f.jwtSpans {
		if m.Type == TypeGeneric && m.Start >= sp[0] && m.End <= sp[1] {
			return true
		}
	}
	if v == jwtIOExample {
		return true
	}
	if stripePublishable.MatchString(v) {
		return true
	}
	if maskedProviderToken(v) {
		return true
	}

	switch m.Type {
	case TypeGeneric, TypeEnvValue:
		for _, sp := range f.dataSpans {
			whole := m.Type == TypeEnvValue && m.Start == sp[0] && m.End == sp[2]
			inside := m.Type == TypeGeneric && m.Start >= sp[1] && m.End <= sp[2]
			if whole || inside {
				return true
			}
		}
		if publicIntegrity(f.text, m) || encodedImage(v) || placeholderValue.MatchString(v) || noncePlaceholder(v) {
			return true
		}
		if m.Type == TypeEnvValue {
			if u := wholeDBURL.FindStringSubmatchIndex(v); u != nil {
				if placeholderValue.MatchString(v[u[4]:u[5]]) || fakeLocalDBURL(v, 0, u[4], u[5]) {
					return true
				}
			}
		}
	case TypeDBConn:
		if placeholderValue.MatchString(v) {
			return true
		}
		if dbScheme.MatchString(f.text[matchStart:]) {
			return fakeLocalDBURL(f.text, matchStart, m.Start, m.End)
		}
		return fakeLocalDBKV(f.text, m.Start, m.End)
	case TypeURLCreds:
		return placeholderValue.MatchString(v)
	case TypeAWSSecret:
		return placeholderValue.MatchString(v) || (len(v) >= 4 && strings.Trim(v, "xX") == "")
	}
	return false
}
