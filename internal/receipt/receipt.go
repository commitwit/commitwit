// Package receipt builds, signs, and verifies allowlist-only CommitWit receipts.
package receipt

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/commitwit/commitwit/internal/check"
)

const (
	SchemaVersion = "1"
	PredicateType = "https://agentoutcome.org/predicate/v1"
	Algorithm     = "ed25519"
)

var allowedChecks = map[string]bool{
	"claim_no_run":       true,
	"claim_contradicted": true,
	"stale_pass":         true,
}

var hexSHARe = regexp.MustCompile(`^[0-9a-fA-F]{7,64}$`)

// Counts holds allowlisted aggregate counters from a check report.
type Counts struct {
	Runs            int            `json:"runs"`
	Claims          int            `json:"claims"`
	Edits           int            `json:"edits"`
	NonCodeEdits    int            `json:"non_code_edits"`
	Findings        int            `json:"findings"`
	Notes           int            `json:"notes"`
	FindingsByCheck map[string]int `json:"findings_by_check"`
}

// RunRecord holds allowlisted per-run status and status provenance.
type RunRecord struct {
	Status       string `json:"status"`
	StatusSource string `json:"status_source"`
	Piped        bool   `json:"piped"`
}

// Timestamps holds allowlisted RFC3339 timestamps.
type Timestamps struct {
	GeneratedAt string `json:"generated_at"`
	FirstEvent  string `json:"first_event,omitempty"`
	LastEvent   string `json:"last_event,omitempty"`
}

// Payload is the allowlist-only signed receipt body. It never contains free
// text, commands, command output, or clear-text file paths.
type Payload struct {
	SchemaVersion    string      `json:"schema_version"`
	PredicateType    string      `json:"predicateType"`
	CommitSHA        string      `json:"commit_sha"`
	ToolVersion      string      `json:"tool_version"`
	TranscriptSHA256 string      `json:"transcript_sha256"`
	Counts           Counts      `json:"counts"`
	Runs             []RunRecord `json:"runs"`
	Timestamps       Timestamps  `json:"timestamps"`
	FilePathHashes   []string    `json:"file_path_hashes"`
}

// Envelope wraps a signed Payload with its Ed25519 signature and public key.
// The receipt proves integrity, not identity.
type Envelope struct {
	Algorithm     string  `json:"algorithm"`
	PredicateType string  `json:"predicateType"`
	PublicKey     string  `json:"public_key"`
	Signature     string  `json:"signature"`
	Payload       Payload `json:"payload"`
}

// ProvenanceLabel maps check.Provenance to its human-readable allowlisted label.
func ProvenanceLabel(p check.Provenance) string {
	switch p {
	case check.FromHook:
		return "hook exit code"
	case check.FromTranscript:
		return "transcript exit code"
	case check.FromOutput:
		return "read from output"
	default:
		return "unknown"
	}
}

func normalizeStatus(s check.Status) string {
	switch s {
	case check.Pass:
		return "pass"
	case check.Fail:
		return "fail"
	default:
		return "unknown"
	}
}

// BuildInput provides the inputs needed to construct an allowlist-only Payload.
type BuildInput struct {
	Report          check.Report
	Events          []check.Event
	TranscriptBytes []byte
	CommitSHA       string
	ToolVersion     string
	Now             time.Time
	// SecretFindings is the number of secret_exposure findings. It is counted
	// in counts.findings and, when non-zero, in counts.findings_by_check.
	SecretFindings int
	// SecretNotes is the number of unknown-status rule (a) notes.
	SecretNotes int
}

// Build constructs an allowlist-only Payload from a check report and transcript.
func Build(in BuildInput) (Payload, error) {
	sha := strings.TrimSpace(in.CommitSHA)
	if !hexSHARe.MatchString(sha) {
		return Payload{}, fmt.Errorf("invalid commit SHA %q", sha)
	}
	sha = strings.ToLower(sha)

	tSum := sha256.Sum256(in.TranscriptBytes)
	tHex := hex.EncodeToString(tSum[:])

	byCheck := map[string]int{
		"claim_no_run":       0,
		"claim_contradicted": 0,
		"stale_pass":         0,
	}
	for _, f := range in.Report.Findings {
		if allowedChecks[f.Check] {
			byCheck[f.Check]++
		}
	}
	if in.SecretFindings > 0 {
		byCheck["secret_exposure"] = in.SecretFindings
	}

	runs := make([]RunRecord, 0, len(in.Report.Runs))
	for _, r := range in.Report.Runs {
		runs = append(runs, RunRecord{
			Status:       normalizeStatus(r.Status),
			StatusSource: ProvenanceLabel(r.Provenance),
			Piped:        r.Piped,
		})
	}

	var firstTS, lastTS string
	pathSet := map[string]bool{}
	for _, ev := range in.Events {
		if ts := normalizeTimestamp(ev.Timestamp); ts != "" {
			if firstTS == "" || ts < firstTS {
				firstTS = ts
			}
			if lastTS == "" || ts > lastTS {
				lastTS = ts
			}
		}
		if ev.Kind == "tool_use" && ev.FilePath != "" {
			switch ev.ToolName {
			case "Edit", "Write", "MultiEdit", "NotebookEdit":
				h := sha256.Sum256([]byte(ev.FilePath))
				pathSet[hex.EncodeToString(h[:])] = true
			}
		}
	}
	pathHashes := make([]string, 0, len(pathSet))
	for h := range pathSet {
		pathHashes = append(pathHashes, h)
	}
	sort.Strings(pathHashes)

	now := in.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}

	return Payload{
		SchemaVersion:    SchemaVersion,
		PredicateType:    PredicateType,
		CommitSHA:        sha,
		ToolVersion:      strings.TrimSpace(in.ToolVersion),
		TranscriptSHA256: tHex,
		Counts: Counts{
			Runs:            len(in.Report.Runs),
			Claims:          len(in.Report.Claims),
			Edits:           in.Report.Edits,
			NonCodeEdits:    in.Report.NonCodeEdits,
			Findings:        len(in.Report.Findings) + in.SecretFindings,
			Notes:           len(in.Report.Notes) + in.SecretNotes,
			FindingsByCheck: byCheck,
		},
		Runs: runs,
		Timestamps: Timestamps{
			GeneratedAt: now.UTC().Format(time.RFC3339),
			FirstEvent:  firstTS,
			LastEvent:   lastTS,
		},
		FilePathHashes: pathHashes,
	}, nil
}

func normalizeTimestamp(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC().Format(time.RFC3339)
		}
	}
	return ""
}

// Sign canonicalises payload, scans it for secrets, signs the canonical bytes
// with priv, and returns the signed Envelope and its canonical JSON bytes.
func Sign(payload Payload, pub ed25519.PublicKey, priv ed25519.PrivateKey) (Envelope, []byte, error) {
	if len(pub) != ed25519.PublicKeySize || len(priv) != ed25519.PrivateKeySize {
		return Envelope{}, nil, errors.New("invalid ed25519 key size")
	}
	canonPayload, err := CanonicalJSON(payload)
	if err != nil {
		return Envelope{}, nil, fmt.Errorf("canonicalise payload: %w", err)
	}
	if hits := ScanSecrets(string(canonPayload)); len(hits) > 0 {
		return Envelope{}, nil, fmt.Errorf("refusing to emit receipt: secret pattern matched (%s)", strings.Join(hits, ", "))
	}

	sig := ed25519.Sign(priv, canonPayload)
	env := Envelope{
		Algorithm:     Algorithm,
		PredicateType: PredicateType,
		PublicKey:     base64.StdEncoding.EncodeToString(pub),
		Signature:     base64.StdEncoding.EncodeToString(sig),
		Payload:       payload,
	}
	envBytes, err := CanonicalJSON(env)
	if err != nil {
		return Envelope{}, nil, fmt.Errorf("canonicalise envelope: %w", err)
	}
	if hits := ScanSecrets(string(envBytes)); len(hits) > 0 {
		return Envelope{}, nil, fmt.Errorf("refusing to emit receipt: secret pattern matched (%s)", strings.Join(hits, ", "))
	}
	return env, envBytes, nil
}

// Verify checks the receipt's structure, predicateType, Ed25519 signature over
// the canonical payload, optional pinned public key, and commit SHA binding.
func Verify(raw []byte, expectedSHA string, pinnedPub ed25519.PublicKey) (Envelope, error) {
	expectedSHA = strings.ToLower(strings.TrimSpace(expectedSHA))
	if !hexSHARe.MatchString(expectedSHA) {
		return Envelope{}, fmt.Errorf("invalid expected SHA %q", expectedSHA)
	}

	var env Envelope
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&env); err != nil {
		return Envelope{}, fmt.Errorf("decode receipt: %w", err)
	}
	if env.Algorithm != Algorithm {
		return Envelope{}, fmt.Errorf("unsupported algorithm %q", env.Algorithm)
	}
	if env.PredicateType != PredicateType || env.Payload.PredicateType != PredicateType {
		return Envelope{}, fmt.Errorf("unexpected predicateType %q", env.PredicateType)
	}
	if env.Payload.SchemaVersion != SchemaVersion {
		return Envelope{}, fmt.Errorf("unsupported schema_version %q", env.Payload.SchemaVersion)
	}

	pubBytes, err := base64.StdEncoding.DecodeString(env.PublicKey)
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		return Envelope{}, errors.New("invalid public_key encoding or length")
	}
	pub := ed25519.PublicKey(pubBytes)
	if len(pinnedPub) > 0 && !bytes.Equal(pub, pinnedPub) {
		return Envelope{}, errors.New("public key does not match pinned key")
	}

	sigBytes, err := base64.StdEncoding.DecodeString(env.Signature)
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return Envelope{}, errors.New("invalid signature encoding or length")
	}

	canonPayload, err := CanonicalJSON(env.Payload)
	if err != nil {
		return Envelope{}, fmt.Errorf("canonicalise payload: %w", err)
	}
	if !ed25519.Verify(pub, canonPayload, sigBytes) {
		return Envelope{}, errors.New("signature verification failed (receipt tampered or invalid)")
	}

	gotSHA := strings.ToLower(strings.TrimSpace(env.Payload.CommitSHA))
	if gotSHA != expectedSHA {
		return Envelope{}, fmt.Errorf("commit SHA mismatch: receipt has %s, expected %s", gotSHA, expectedSHA)
	}
	return env, nil
}

// GitHeadSHA returns the current git HEAD commit SHA in dir (or cwd if empty).
func GitHeadSHA(dir string) (string, error) {
	cmd := exec.Command("git", "rev-parse", "HEAD")
	if dir != "" {
		cmd.Dir = dir
	}
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("git rev-parse HEAD: %w", err)
	}
	sha := strings.TrimSpace(string(out))
	if !hexSHARe.MatchString(sha) {
		return "", fmt.Errorf("unexpected git rev-parse HEAD output %q", sha)
	}
	return sha, nil
}
