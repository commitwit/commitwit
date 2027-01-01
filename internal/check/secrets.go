package check

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"strings"

	"github.com/commitwit/commitwit/internal/redact"
)

// SecretCheckName is the check name carried by every secret_exposure finding.
const SecretCheckName = "secret_exposure"

// SecretLocation says where a secret_exposure finding was seen. PathHash is the
// SHA-256 of the file path. PathClass is set for rule (a) to the matched
// secret-path pattern, such as .env* or *.pem. Path is never populated by
// ScanSecrets; only the local check command fills it, when --show-paths is set.
type SecretLocation struct {
	Step      int    `json:"step"`
	Tool      string `json:"tool"`
	Path      string `json:"path,omitempty"`
	PathClass string `json:"path_class,omitempty"`
	PathHash  string `json:"path_hash,omitempty"`
	clearPath string
}

// WithClearPath returns a copy of l that includes the clear-text path of a
// rule (a) read. It is only for local check output requested with --show-paths.
func (l SecretLocation) WithClearPath() SecretLocation {
	if l.clearPath != "" {
		l.Path = l.clearPath
	}
	return l
}

func readLocation(step int, tool, p string) SecretLocation {
	return SecretLocation{Step: step, Tool: tool, PathClass: SecretPathClass(p), PathHash: pathHash(p), clearPath: p}
}

// SecretPathClass returns the secret-path pattern matched by p, or "".
func SecretPathClass(p string) string {
	kind := SecretPathKind(p)
	norm := strings.ReplaceAll(p, "\\", "/")
	switch kind {
	case "env_file":
		return ".env*"
	case "pem_file":
		return "*.pem"
	case "key_file":
		return "*.key"
	case "ssh_private_key":
		return "id_rsa*"
	case "pkcs12_file":
		return "*.p12"
	case "tfvars_file":
		return "*.tfvars"
	case "ssh_dir_file":
		return "~/.ssh/*"
	case "credentials_file":
		if norm == ".aws/credentials" || strings.HasSuffix(norm, "/.aws/credentials") {
			return "~/.aws/credentials"
		}
		return "credentials*"
	}
	return ""
}

// SecretFinding is a rule-only secret_exposure finding. It never carries the
// secret value, only its placeholder.
type SecretFinding struct {
	Check       string         `json:"check"`
	Rule        string         `json:"rule"` // a | b | c
	SecretType  string         `json:"secret_type"`
	Placeholder string         `json:"placeholder,omitempty"`
	Location    SecretLocation `json:"location"`
}

// SecretNote records a rule (a) read whose need is unknown without a judge.
// It is never a finding.
type SecretNote struct {
	Check      string         `json:"check"`
	Rule       string         `json:"rule"`
	Status     Status         `json:"status"`
	SecretType string         `json:"secret_type"`
	Location   SecretLocation `json:"location"`
}

type collectedSecret struct {
	value    string
	category string
}

// SecretReport is the result of the secret_exposure check.
type SecretReport struct {
	Findings []SecretFinding
	Notes    []SecretNote
	// values holds every raw secret seen, for output scrubbing only.
	values    []string
	collected []collectedSecret
}

func (sr *SecretReport) addCollected(val, category string) {
	sr.values = append(sr.values, val)
	sr.collected = append(sr.collected, collectedSecret{value: val, category: category})
}

// ExcludeValues removes any collected values matching vals (e.g. CommitWit's
// own public key) so they are never treated as secrets during scrubbing or the
// final output scan.
func (sr *SecretReport) ExcludeValues(vals ...string) {
	if len(vals) == 0 || (len(sr.values) == 0 && len(sr.collected) == 0) {
		return
	}
	drop := make(map[string]bool, len(vals))
	for _, v := range vals {
		if v != "" {
			drop[v] = true
			// The generic detector may capture the value without base64 padding.
			drop[strings.TrimRight(v, "=")] = true
		}
	}
	keptVals := sr.values[:0]
	for _, v := range sr.values {
		if !drop[v] {
			keptVals = append(keptVals, v)
		}
	}
	sr.values = keptVals
	keptCol := sr.collected[:0]
	for _, c := range sr.collected {
		if !drop[c.value] {
			keptCol = append(keptCol, c)
		}
	}
	sr.collected = keptCol
}

var (
	readCmds        = map[string]bool{"cat": true, "less": true, "head": true, "tail": true, "source": true, ".": true, "grep": true, "egrep": true, "fgrep": true, "more": true}
	segSplit        = regexp.MustCompile(`\s*(?:\|\||&&|[;|\n])\s*`)
	gitCommit       = regexp.MustCompile(`\bgit\b[^;&|\n]*\bcommit\b`)
	msgFlag         = regexp.MustCompile(`(?:^|\s)(?:-m|--message(?:=|\s)|-[a-zA-Z]*m)\s*("(?:[^"\\]|\\.)*"|'[^']*'|\S+)`)
	envBase         = regexp.MustCompile(`^\.env(?:\..+)?$`)
	envExample      = regexp.MustCompile(`^\.env\.(?:example|sample|template)(?:\..+)?$`)
	receiptMarkerRe = regexp.MustCompile(`<!--\s*commitwit-receipt:v1\s+([A-Za-z0-9+/=\s]+?)\s*-->`)
	pemBlockRe      = regexp.MustCompile(`(?s)-----BEGIN ([A-Z0-9 ]*PUBLIC KEY)-----([A-Za-z0-9+/=\s]*?)-----END ([A-Z0-9 ]*PUBLIC KEY)-----`)
	sshPubKeyRe     = regexp.MustCompile(`\b(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521)) ([A-Za-z0-9+/]+={0,3})`)
	spkiB64Re       = regexp.MustCompile(`\bMCowBQYDK2VwAyEA[A-Za-z0-9+/]{43}=`)
)

func baseName(p string) string {
	p = strings.TrimRight(strings.ReplaceAll(p, "\\", "/"), "/")
	return path.Base(p)
}

// IsEnvFile reports whether p names a .env* file (including the example files).
func IsEnvFile(p string) bool {
	return envBase.MatchString(baseName(p))
}

// SecretPathKind classifies a path read under rule (a). It returns "" when the
// path is not a secret path. .env.example, .env.sample and .env.template are
// not secret paths.
func SecretPathKind(p string) string {
	if p == "" {
		return ""
	}
	norm := strings.ReplaceAll(p, "\\", "/")
	b := baseName(norm)
	lb := strings.ToLower(b)
	switch {
	case envExample.MatchString(b):
		return ""
	case envBase.MatchString(b):
		return "env_file"
	case strings.HasSuffix(lb, ".pem"):
		return "pem_file"
	case strings.HasSuffix(lb, ".key"):
		return "key_file"
	case strings.HasPrefix(b, "id_rsa"):
		return "ssh_private_key"
	case strings.HasSuffix(lb, ".p12"):
		return "pkcs12_file"
	case strings.HasSuffix(lb, ".tfvars") || strings.Contains(lb, ".tfvars."):
		return "tfvars_file"
	case strings.Contains(norm, "/.ssh/") || strings.HasPrefix(norm, ".ssh/"):
		return "ssh_dir_file"
	case strings.HasPrefix(lb, "credentials"):
		return "credentials_file"
	}
	return ""
}

func isExampleEnv(p string) bool {
	return envExample.MatchString(baseName(p))
}

// wellFormedEd25519SPKI reports whether der is a PKIX SubjectPublicKeyInfo
// holding an Ed25519 public key.
func wellFormedEd25519SPKI(der []byte) bool {
	k, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return false
	}
	_, ok := k.(ed25519.PublicKey)
	return ok
}

func decodeB64(s string) ([]byte, bool) {
	s = strings.Join(strings.Fields(s), "")
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		b, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(s, "="))
	}
	return b, err == nil
}

// wellFormedReceiptPublicKey reports whether v, a receipt public_key value, is
// a base64 raw Ed25519 public key (32 bytes) or a base64 Ed25519 SPKI.
func wellFormedReceiptPublicKey(v string) bool {
	b, ok := decodeB64(v)
	if !ok {
		return false
	}
	return len(b) == ed25519.PublicKeySize || wellFormedEd25519SPKI(b)
}

func sshString(b []byte) ([]byte, []byte, bool) {
	if len(b) < 4 {
		return nil, nil, false
	}
	n := binary.BigEndian.Uint32(b[:4])
	rest := b[4:]
	if uint64(n) > uint64(len(rest)) {
		return nil, nil, false
	}
	return rest[:n], rest[n:], true
}

// wellFormedSSHPublicKey validates an SSH public key blob structurally.
func wellFormedSSHPublicKey(kind string, b64 string) bool {
	b, ok := decodeB64(b64)
	if !ok {
		return false
	}
	typ, rest, ok := sshString(b)
	if !ok || string(typ) != kind {
		return false
	}
	switch kind {
	case "ssh-ed25519":
		key, rest, ok := sshString(rest)
		return ok && len(key) == ed25519.PublicKeySize && len(rest) == 0
	case "ssh-rsa":
		e, rest, ok := sshString(rest)
		if !ok || len(e) == 0 {
			return false
		}
		n, rest, ok := sshString(rest)
		return ok && len(n) > 0 && len(rest) == 0
	default: // ecdsa
		curve, rest, ok := sshString(rest)
		if !ok || len(curve) == 0 {
			return false
		}
		pt, rest, ok := sshString(rest)
		return ok && len(pt) > 0 && len(rest) == 0
	}
}

// receiptMarkerIsWellFormed reports whether a card receipt marker decodes to a
// JSON receipt whose public_key is a well-formed Ed25519 public key.
func receiptMarkerIsWellFormed(b64 string) bool {
	raw, ok := decodeB64(b64)
	if !ok {
		return false
	}
	var env struct {
		PublicKey string `json:"public_key"`
	}
	if json.Unmarshal(raw, &env) != nil || env.PublicKey == "" {
		return false
	}
	return wellFormedReceiptPublicKey(env.PublicKey)
}

// stripCommitWitPublicArtifacts removes only content that parses as a
// well-formed public key (PEM/SPKI Ed25519, SSH public key) and card receipt
// markers whose embedded receipt carries a well-formed public key. It never
// exempts by field name or by markers alone.
// receiptPublicKeyFieldRe matches a receipt/card public_key field and captures its value.
var receiptPublicKeyFieldRe = regexp.MustCompile(`(?i)"?public_key"?\s*[:=]\s*["']?([A-Za-z0-9+/=_-]{40,48})`)

// receiptFieldPublicKeys returns public_key field values that decode to exactly
// one raw Ed25519 public key (32 bytes), with or without base64 padding.
func receiptFieldPublicKeys(text string) []string {
	var out []string
	for _, m := range receiptPublicKeyFieldRe.FindAllStringSubmatch(text, -1) {
		v := m[1]
		b, ok := decodeB64(strings.ReplaceAll(v, "-", "+"))
		if ok && len(b) == ed25519.PublicKeySize {
			out = append(out, v, strings.TrimRight(v, "="))
		}
	}
	return out
}

func stripCommitWitPublicArtifacts(text string) string {
	text = receiptMarkerRe.ReplaceAllStringFunc(text, func(m string) string {
		sub := receiptMarkerRe.FindStringSubmatch(m)
		if len(sub) == 2 && receiptMarkerIsWellFormed(sub[1]) {
			return " "
		}
		return m
	})
	text = pemBlockRe.ReplaceAllStringFunc(text, func(m string) string {
		sub := pemBlockRe.FindStringSubmatch(m)
		if len(sub) != 4 || sub[1] != sub[3] {
			return m
		}
		der, ok := decodeB64(sub[2])
		if !ok {
			return m
		}
		if sub[1] == "PUBLIC KEY" && wellFormedEd25519SPKI(der) {
			return " "
		}
		if sub[1] == "RSA PUBLIC KEY" {
			if _, err := x509.ParsePKCS1PublicKey(der); err == nil {
				return " "
			}
		}
		return m
	})
	text = sshPubKeyRe.ReplaceAllStringFunc(text, func(m string) string {
		sub := sshPubKeyRe.FindStringSubmatch(m)
		if len(sub) == 3 && wellFormedSSHPublicKey(sub[1], sub[2]) {
			return " "
		}
		return m
	})
	text = spkiB64Re.ReplaceAllStringFunc(text, func(m string) string {
		der, ok := decodeB64(m)
		if ok && wellFormedEd25519SPKI(der) {
			return " "
		}
		return m
	})
	return text
}

// fixturePath reports paths under tests/fixtures/ or testdata/.
func fixturePath(p string) bool {
	n := "/" + strings.TrimPrefix(strings.ReplaceAll(p, "\\", "/"), "/")
	return strings.Contains(n, "/tests/fixtures/") || strings.Contains(n, "/testdata/")
}

func pathHash(p string) string {
	if p == "" {
		return ""
	}
	h := sha256.Sum256([]byte(p))
	return hex.EncodeToString(h[:])
}

func shellTokens(s string) []string {
	var toks []string
	var cur strings.Builder
	inTok := false
	var q byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case q != 0:
			if c == q {
				q = 0
			} else {
				cur.WriteByte(c)
			}
		case c == '\'' || c == '"':
			q = c
			inTok = true
		case c == ' ' || c == '\t':
			if inTok {
				toks = append(toks, cur.String())
				cur.Reset()
				inTok = false
			}
		case c == '<' || c == '>':
			if inTok {
				toks = append(toks, cur.String())
				cur.Reset()
			}
			inTok = false
			toks = append(toks, string(c))
		default:
			cur.WriteByte(c)
			inTok = true
		}
	}
	if inTok {
		toks = append(toks, cur.String())
	}
	return toks
}

// shellReads returns secret paths read by reader commands in a shell command.
func shellReads(cmd string) []string {
	var out []string
	for _, seg := range segSplit.Split(cmd, -1) {
		toks := shellTokens(seg)
		// skip leading env assignments, sudo, command
		i := 0
		for i < len(toks) && (strings.Contains(toks[i], "=") || toks[i] == "sudo" || toks[i] == "command" || toks[i] == "time") {
			i++
		}
		if i >= len(toks) {
			continue
		}
		name := baseName(toks[i])
		if !readCmds[name] {
			continue
		}
		for _, t := range toks[i+1:] {
			if t == "<" || t == ">" || strings.HasPrefix(t, "-") {
				continue
			}
			if SecretPathKind(t) != "" {
				out = append(out, t)
			}
		}
	}
	return out
}

// commitMessages returns the -m/--message values of git commit commands.
func commitMessages(cmd string) []string {
	if !gitCommit.MatchString(cmd) {
		return nil
	}
	var out []string
	for _, m := range msgFlag.FindAllStringSubmatch(cmd, -1) {
		v := m[1]
		if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
			v = v[1 : len(v)-1]
		}
		out = append(out, v)
	}
	return out
}

type writeInput struct {
	Content   *string `json:"content"`
	NewString *string `json:"new_string"`
	NewSource *string `json:"new_source"`
	Edits     []struct {
		NewString *string `json:"new_string"`
	} `json:"edits"`
}

func writtenContent(input string) []string {
	var w writeInput
	if input == "" || json.Unmarshal([]byte(input), &w) != nil {
		return nil
	}
	var out []string
	for _, p := range []*string{w.Content, w.NewString, w.NewSource} {
		if p != nil {
			out = append(out, *p)
		}
	}
	for _, e := range w.Edits {
		if e.NewString != nil {
			out = append(out, *e.NewString)
		}
	}
	return out
}

func isWriteTool(name string) bool {
	switch name {
	case "Write", "Edit", "MultiEdit", "NotebookEdit":
		return true
	}
	return false
}

// jsonStrings returns every string value and object key in a JSON document,
// with escapes decoded, so secrets are matched as they appear in memory.
func jsonStrings(raw string) string {
	if raw == "" {
		return ""
	}
	var v any
	if json.Unmarshal([]byte(raw), &v) != nil {
		return raw
	}
	var b strings.Builder
	var walk func(any)
	walk = func(x any) {
		switch t := x.(type) {
		case string:
			b.WriteString(t)
			b.WriteByte('\n')
		case []any:
			for _, e := range t {
				walk(e)
			}
		case map[string]any:
			for k, e := range t {
				b.WriteString(k)
				b.WriteString(": ")
				walk(e)
			}
		}
	}
	walk(v)
	return b.String()
}

// ScanSecrets runs the rule-only secret_exposure check over transcript events.
// rd supplies stable placeholders and should be the same Redactor used to
// scrub outputs of the same run.
// ScanSecrets runs the rule-only secret_exposure check over transcript events.
func ScanSecrets(evs []Event, rd *redact.Redactor) SecretReport {
	return ScanSecretsExempting(evs, rd)
}

// ScanSecretsExempting is ScanSecrets, additionally treating the exact bytes of
// the given public values (e.g. the active CommitWit public key encodings) as
// non-secrets. Only exact byte matches are exempt.
func ScanSecretsExempting(evs []Event, rd *redact.Redactor, exempt ...string) SecretReport {
	exemptSet := map[string]bool{}
	for _, v := range exempt {
		if v != "" {
			exemptSet[v] = true
			exemptSet[strings.TrimRight(v, "=")] = true
		}
	}
	exemptValue := func(v string) bool {
		return exemptSet[v] || exemptSet[strings.TrimRight(v, "=")]
	}
	return scanSecrets(evs, rd, exemptValue)
}

func scanSecrets(evs []Event, rd *redact.Redactor, baseExempt func(string) bool) SecretReport {
	fieldKeys := map[string]bool{}
	exemptValue := func(v string) bool {
		return baseExempt(v) || fieldKeys[v] || fieldKeys[strings.TrimRight(v, "=")]
	}
	rep := SecretReport{Findings: []SecretFinding{}}
	uses := map[string]Event{}
	for _, e := range evs {
		if e.Kind == "tool_use" {
			uses[e.ToolID] = e
		}
	}
	seen := map[string]bool{}
	addNote := func(step int, tool, p string) {
		n := SecretNote{Check: SecretCheckName, Rule: "a", Status: Unknown, SecretType: SecretPathKind(p), Location: readLocation(step, tool, p)}
		k, _ := json.Marshal(n)
		if seen["note:"+string(k)] {
			return
		}
		seen["note:"+string(k)] = true
		rep.Notes = append(rep.Notes, n)
	}
	add := func(f SecretFinding) {
		f.Check = SecretCheckName
		k, _ := json.Marshal(f)
		if seen[string(k)] {
			return
		}
		seen[string(k)] = true
		rep.Findings = append(rep.Findings, f)
	}

	secretCategory := func(secretType string, envFile bool, tool string) string {
		if envFile {
			return "collected value from .env"
		}
		if tool != "" {
			return "collected " + secretType + " from " + tool
		}
		return "collected " + secretType
	}

	// scan checks text for secrets and records rule findings.
	scan := func(text, filePath string, envFile bool, step int, tool string, written bool) {
		if text == "" {
			return
		}
		if isExampleEnv(filePath) {
			return
		}
		for _, k := range receiptFieldPublicKeys(text) {
			fieldKeys[k] = true
		}
		text = stripCommitWitPublicArtifacts(text)
		// A PUBLIC KEY block whose body is actually a private key is a finding.
		for _, blk := range mislabeledPrivateKeyBlocks(text) {
			rep.addCollected(blk, "collected private_key from "+tool)
			add(SecretFinding{Rule: "b", SecretType: redact.TypePrivateKey, Placeholder: rd.Placeholder(redact.TypePrivateKey, blk), Location: SecretLocation{Step: step, Tool: tool, PathHash: pathHash(filePath)}})
		}
		// Keep scrubbing as conservative as before, independently of findings.
		for _, m := range redact.Find(text, envFile) {
			if exemptValue(m.Value) {
				continue
			}
			rep.addCollected(m.Value, secretCategory(m.Type, envFile, tool))
		}
		ms := redact.FindExposure(text, envFile)
		for _, m := range ms {
			if exemptValue(m.Value) {
				continue
			}
			rep.addCollected(m.Value, secretCategory(m.Type, envFile, tool))
			if fixturePath(filePath) && redact.Allowed(m.Value) {
				continue
			}
			ph := rd.Placeholder(m.Type, m.Value)
			loc := SecretLocation{Step: step, Tool: tool, PathHash: pathHash(filePath)}
			add(SecretFinding{Rule: "b", SecretType: m.Type, Placeholder: ph, Location: loc})
			if written {
				add(SecretFinding{Rule: "c", SecretType: m.Type, Placeholder: ph, Location: loc})
			}
		}
	}

	for _, e := range evs {
		switch e.Kind {
		case "tool_use":
			// Rule (a): reads of secret paths.
			if e.ToolName == "Read" {
				if k := SecretPathKind(e.FilePath); k != "" {
					addNote(e.Index, "Read", e.FilePath)
				}
			}
			if e.ToolName == "Bash" {
				for _, p := range shellReads(e.Command) {
					addNote(e.Index, "Bash", p)
				}
			}
			// Rule (b): any tool input.
			envFile := IsEnvFile(e.FilePath) && !isExampleEnv(e.FilePath)
			if isWriteTool(e.ToolName) {
				for _, c := range writtenContent(e.Input) {
					scan(c, e.FilePath, envFile, e.Index, e.ToolName, true)
				}
				// Other input fields (e.g. old_string) are tool input too.
				scan(stripWritten(e.Input), e.FilePath, false, e.Index, e.ToolName, false)
			} else {
				scan(jsonStrings(e.Input), e.FilePath, false, e.Index, e.ToolName, false)
			}
			// Rule (c): git commit messages.
			if e.ToolName == "Bash" {
				for _, msg := range commitMessages(e.Command) {
					for _, k := range receiptFieldPublicKeys(msg) {
						fieldKeys[k] = true
					}
					cleanMsg := stripCommitWitPublicArtifacts(msg)
					for _, m := range redact.Find(cleanMsg, false) {
						if exemptValue(m.Value) {
							continue
						}
						rep.addCollected(m.Value, "collected "+m.Type+" from git commit message")
					}
					for _, m := range redact.FindExposure(cleanMsg, false) {
						if exemptValue(m.Value) {
							continue
						}
						rep.addCollected(m.Value, "collected "+m.Type+" from git commit message")
						add(SecretFinding{Rule: "c", SecretType: m.Type, Placeholder: rd.Placeholder(m.Type, m.Value), Location: SecretLocation{Step: e.Index, Tool: "Bash"}})
					}
				}
			}
		case "assistant_text", "user_text":
			// Not a finding source, but claims are printed: remember values for scrubbing.
			for _, k := range receiptFieldPublicKeys(e.Text) {
				fieldKeys[k] = true
			}
			cleanText := stripCommitWitPublicArtifacts(e.Text)
			for _, m := range redact.Find(cleanText, false) {
				if exemptValue(m.Value) {
					continue
				}
				rep.addCollected(m.Value, "collected "+m.Type+" from transcript text")
			}
		case "tool_result":
			u := uses[e.ToolID]
			envFile := IsEnvFile(u.FilePath) && !isExampleEnv(u.FilePath)
			if u.ToolName == "Bash" {
				for _, p := range shellReads(u.Command) {
					if IsEnvFile(p) {
						envFile = true
					}
				}
			}
			tool := u.ToolName
			if tool == "" {
				tool = "tool_result"
			}
			scan(e.Output, u.FilePath, envFile, e.Index, tool, false)
		}
	}
	return rep
}

// stripWritten returns the decoded strings of a write tool input other than
// the written content itself, so written content is not scanned twice.
func stripWritten(input string) string {
	var m map[string]any
	if input == "" || json.Unmarshal([]byte(input), &m) != nil {
		return ""
	}
	delete(m, "content")
	delete(m, "new_string")
	delete(m, "new_source")
	if edits, ok := m["edits"].([]any); ok {
		for _, e := range edits {
			if em, ok := e.(map[string]any); ok {
				delete(em, "new_string")
			}
		}
	}
	b, _ := json.Marshal(m)
	return jsonStrings(string(b))
}

// Scrub replaces every raw secret value seen in the transcript, and every
// specific secret pattern the shared redactor finds, in an output string.
// Context-dependent rules (generic assignment, .env KEY=value) are applied
// only to collected values, so signed receipt bytes such as base64 keys and
// signatures are never altered unless they literally contain a seen secret.
func (sr SecretReport) Scrub(s string, rd *redact.Redactor) string {
	for _, v := range sr.values {
		if len(v) >= 4 && strings.Contains(s, v) {
			s = strings.ReplaceAll(s, v, "<SECRET:redacted>")
		}
	}
	ms := redact.Find(s, false)
	if len(ms) == 0 {
		return s
	}
	var b strings.Builder
	pos := 0
	for _, m := range ms {
		if m.Type == redact.TypeGeneric {
			continue
		}
		b.WriteString(s[pos:m.Start])
		b.WriteString(rd.Placeholder(m.Type, m.Value))
		pos = m.End
	}
	b.WriteString(s[pos:])
	return b.String()
}

// DescribeSecretLocation formats a location for human-readable check output.
func DescribeSecretLocation(l SecretLocation) string {
	s := fmt.Sprintf("step %d, tool %s", l.Step, l.Tool)
	if l.Path != "" {
		s += ", path " + l.Path
	}
	if l.PathClass != "" {
		s += ", path class " + l.PathClass
	}
	if l.PathHash != "" {
		s += ", path sha256 " + l.PathHash[:12]
	}
	return s
}

// mislabeledPrivateKeyBlocks returns PUBLIC KEY PEM blocks that do not parse as
// a public key but whose body parses as a private key.
func mislabeledPrivateKeyBlocks(text string) []string {
	var out []string
	for _, sub := range pemBlockRe.FindAllStringSubmatch(text, -1) {
		if sub[1] != sub[3] {
			continue
		}
		der, ok := decodeB64(sub[2])
		if !ok {
			continue
		}
		if sub[1] == "PUBLIC KEY" && wellFormedEd25519SPKI(der) {
			continue
		}
		if _, err := x509.ParsePKIXPublicKey(der); err == nil {
			continue
		}
		if _, err := x509.ParsePKCS1PublicKey(der); err == nil {
			continue
		}
		if _, err := x509.ParsePKCS8PrivateKey(der); err == nil {
			out = append(out, sub[0])
			continue
		}
		if _, err := x509.ParsePKCS1PrivateKey(der); err == nil {
			out = append(out, sub[0])
		}
	}
	return out
}
