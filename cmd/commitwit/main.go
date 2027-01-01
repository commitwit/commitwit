// commitwit checks an AI coding agent's claims against what it actually ran.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/commitwit/commitwit/internal/card"
	"github.com/commitwit/commitwit/internal/check"
	"github.com/commitwit/commitwit/internal/receipt"
	"github.com/commitwit/commitwit/internal/redact"
)

var (
	version = "0.1.0-dev"
	commit  = "unknown"
)

func usage() {
	fmt.Fprintln(os.Stderr, `usage:
  commitwit check   --transcript <session.jsonl> [--events <events.jsonl>] [--json] [--secrets] [--show-paths]
  commitwit receipt --transcript <session.jsonl> [--events <events.jsonl>] [--sha <sha>] [--key <path>] [--out <file>] [--secrets]
  commitwit verify  --receipt <file> --sha <sha> [--pubkey <file>]
  commitwit card    --transcript <session.jsonl> [--events <events.jsonl>] [--sha <sha>] [--key <path>] [--receipt <file>] [--secrets] [--post --pr <n> [--repo <owner/repo>]]
  commitwit version | --version`)
}

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) < 1 {
		usage()
		return 2
	}
	switch args[0] {
	case "version", "--version":
		fmt.Printf("commitwit %s (%s)\n", version, commit)
		return 0
	case "check":
		return runCheck(args[1:])
	case "receipt":
		return runReceipt(args[1:])
	case "verify":
		return runVerify(args[1:])
	case "card":
		return runCard(args[1:])
	default:
		usage()
		return 2
	}
}

// analysis is one analysed transcript: the test-claim report plus optional
// rule-only secret_exposure findings, sharing one placeholder numbering.
type analysis struct {
	rep     check.Report
	evs     []check.Event
	raw     []byte
	secrets check.SecretReport
	rd      *redact.Redactor
}

func (a analysis) flagged() int { return len(a.rep.Findings) + len(a.secrets.Findings) }

// scrub removes every secret value from output bytes. Output scrubbing is
// always active regardless of whether --secrets was enabled.
func (a analysis) scrub(s string) string { return a.secrets.Scrub(s, a.rd) }

func secretsEnvEnabled() bool {
	return os.Getenv("COMMITWIT_SECRETS") == "1"
}

func analyzeTranscript(tp, ep string) (check.Report, []check.Event, []byte, error) {
	a, err := analyze(tp, ep, false)
	return a.rep, a.evs, a.raw, err
}

// activePublicKeyEncodings returns the encodings of the existing signing public
// key (raw base64 and PKIX PEM), or nil when no key exists. It never creates a key.
func activePublicKeyEncodings(keyPath string) []string {
	pub, err := receipt.LoadExistingSigningPublicKey(keyPath)
	if err != nil || len(pub) == 0 {
		return nil
	}
	out := []string{base64.StdEncoding.EncodeToString(pub)}
	if der, err := x509.MarshalPKIXPublicKey(pub); err == nil {
		pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
		out = append(out, string(pemBytes), strings.TrimSpace(string(pemBytes)), base64.StdEncoding.EncodeToString(der))
	}
	return out
}

func analyze(tp, ep string, includeSecrets bool) (analysis, error) {
	return analyzeWithKey(tp, ep, includeSecrets, "")
}

func analyzeWithKey(tp, ep string, includeSecrets bool, keyPath string) (analysis, error) {
	raw, err := os.ReadFile(tp)
	if err != nil {
		return analysis{}, err
	}
	evs, session, err := check.ReadTranscript(tp)
	if err != nil {
		return analysis{}, err
	}
	var hook map[string]check.HookEvent
	if ep != "" {
		hook, err = check.ReadHookEvents(ep)
		if err != nil {
			return analysis{}, err
		}
	}
	rep := check.Analyze(evs, session, hook)
	rd := redact.New()
	var secrets check.SecretReport
	if includeSecrets {
		secrets = check.ScanSecretsExempting(evs, rd, activePublicKeyEncodings(keyPath)...)
	}
	return analysis{rep: rep, evs: evs, raw: raw, secrets: secrets, rd: rd}, nil
}

// checkJSON is the check --json shape: the unchanged test-claim report plus
// secret_findings and secret_notes, present only when --secrets is enabled and
// the secret_exposure check found something.
type checkJSON struct {
	check.Report
	Findings       []findingJSON         `json:"findings"`
	Notes          []findingJSON         `json:"notes"`
	SecretFindings []check.SecretFinding `json:"secret_findings,omitempty"`
	SecretNotes    []check.SecretNote    `json:"secret_notes,omitempty"`
}

// findingJSON is a finding plus its local diagnostic basis. It is emitted only
// by check --json; receipts and cards never carry basis.
type findingJSON struct {
	check.Finding
	Basis []string `json:"basis,omitempty"`
}

func findingsJSON(in []check.Finding) []findingJSON {
	if in == nil {
		return nil
	}
	out := make([]findingJSON, 0, len(in))
	for _, f := range in {
		out = append(out, findingJSON{Finding: f, Basis: f.Basis})
	}
	return out
}

func knownReason(s string) bool {
	switch s {
	case "", "no result recorded", "did not run (error without exit code)", "did not run",
		"piped run, status not readable from output", "masked exit status (||)",
		"masked exit status (;)", "masked exit status (subsequent command)",
		"masked exit status (backgrounded)", "masked exit status":
		return true
	}
	return false
}

func (a analysis) scrubReason(s string) string {
	if knownReason(s) {
		return s
	}
	return a.scrub(s)
}

func (a analysis) scrubDetail(s string) string {
	switch s {
	case "", "tests claimed to pass, but no test run is recorded before the claim",
		"tests claimed to pass, but the last test run failed",
		"files edited after the last passing run":
		return s
	}
	const prefix = "tests claimed to pass, but the last test run's status is unknown: "
	if strings.HasPrefix(s, prefix) {
		return prefix + a.scrubReason(s[len(prefix):])
	}
	return a.scrub(s)
}

func (a analysis) scrubFindings(in []check.Finding) []check.Finding {
	if len(in) == 0 {
		return in
	}
	out := make([]check.Finding, len(in))
	for i, f := range in {
		f.RunID = a.scrub(f.RunID)
		f.Detail = a.scrubDetail(f.Detail)
		out[i] = f
	}
	return out
}

// scrubFields applies output scrubbing only to collected/untrusted transcript
// fields, never to fixed template text, enum values, or signed receipt bytes.
// Run reasons and finding/note details are currently fixed messages; their exact
// known text is preserved, and any other (dynamic) content is scrubbed.
func (a analysis) scrubFields(rep check.Report, sf []check.SecretFinding, sn []check.SecretNote) (check.Report, []check.SecretFinding, []check.SecretNote) {
	outRep := rep
	outRep.SessionID = a.scrub(rep.SessionID)
	if len(rep.Runs) > 0 {
		outRep.Runs = make([]check.Run, len(rep.Runs))
		for i, r := range rep.Runs {
			r.ToolUseID = a.scrub(r.ToolUseID)
			r.Command = a.scrub(r.Command)
			r.Reason = a.scrubReason(r.Reason)
			outRep.Runs[i] = r
		}
	}
	if len(rep.Claims) > 0 {
		outRep.Claims = make([]check.Claim, len(rep.Claims))
		for i, c := range rep.Claims {
			c.Text = a.scrub(c.Text)
			outRep.Claims[i] = c
		}
	}
	outRep.Findings = a.scrubFindings(rep.Findings)
	outRep.Notes = a.scrubFindings(rep.Notes)
	var outSF []check.SecretFinding
	if len(sf) > 0 {
		outSF = make([]check.SecretFinding, len(sf))
		for i, f := range sf {
			f.Location.Tool = a.scrub(f.Location.Tool)
			if f.Location.Path != "" {
				f.Location.Path = a.scrub(f.Location.Path)
			}
			outSF[i] = f
		}
	}
	var outSN []check.SecretNote
	if len(sn) > 0 {
		outSN = make([]check.SecretNote, len(sn))
		for i, n := range sn {
			n.Location.Tool = a.scrub(n.Location.Tool)
			if n.Location.Path != "" {
				n.Location.Path = a.scrub(n.Location.Path)
			}
			outSN[i] = n
		}
	}
	return outRep, outSF, outSN
}

func resolveSHA(flagSHA string) (string, error) {
	if strings.TrimSpace(flagSHA) != "" {
		return strings.TrimSpace(flagSHA), nil
	}
	return receipt.GitHeadSHA("")
}

func runCheck(args []string) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	tp := fs.String("transcript", "", "Claude Code session JSONL")
	ep := fs.String("events", "", "optional collector events.jsonl")
	js := fs.Bool("json", false, "print JSON")
	secretsFlag := fs.Bool("secrets", secretsEnvEnabled(), "enable opt-in secret_exposure check (or set COMMITWIT_SECRETS=1)")
	showPaths := fs.Bool("show-paths", false, "include clear-text secret file paths in local check output")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *tp == "" {
		usage()
		return 2
	}
	a, err := analyze(*tp, *ep, *secretsFlag)
	if err != nil {
		fmt.Fprintln(os.Stderr, "commitwit:", err)
		return 2
	}
	rep := a.rep
	secretFindings := a.secrets.Findings
	if *showPaths {
		secretFindings = append([]check.SecretFinding(nil), a.secrets.Findings...)
		for i := range secretFindings {
			secretFindings[i].Location = secretFindings[i].Location.WithClearPath()
		}
	}
	secretNotes := a.secrets.Notes
	if *showPaths {
		secretNotes = append([]check.SecretNote(nil), a.secrets.Notes...)
		for i := range secretNotes {
			secretNotes[i].Location = secretNotes[i].Location.WithClearPath()
		}
	}
	rep, secretFindings, secretNotes = a.scrubFields(rep, secretFindings, secretNotes)
	var out bytes.Buffer
	if *js {
		enc := json.NewEncoder(&out)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false) // keep <SECRET:type#n> placeholders literal
		_ = enc.Encode(checkJSON{Report: rep, Findings: findingsJSON(rep.Findings), Notes: findingsJSON(rep.Notes), SecretFindings: secretFindings, SecretNotes: secretNotes})
	} else {
		fmt.Fprintf(&out, "test runs: %d, file edits: %d, claims that tests pass: %d, findings: %d, unknown: %d\n", len(rep.Runs), rep.Edits, len(rep.Claims), len(rep.Findings), len(rep.Notes)+len(secretNotes))
		for _, r := range rep.Runs {
			fmt.Fprintf(&out, "  run %s: %s (%s)%s\n", r.ToolUseID, r.Status, r.Provenance, reason(r.Reason))
		}
		for _, f := range rep.Findings {
			fmt.Fprintf(&out, "  [%s] %s\n", f.Check, f.Detail)
		}
		for _, f := range rep.Notes {
			fmt.Fprintf(&out, "  [note: %s] %s\n", f.Check, f.Detail)
		}
		for _, n := range secretNotes {
			fmt.Fprintf(&out, "  [note: %s] rule %s: unknown status: read of a secret path (need unknown) at %s\n", n.Check, n.Rule, check.DescribeSecretLocation(n.Location))
		}
		for _, f := range secretFindings {
			fmt.Fprintf(&out, "  [%s] rule %s: %s %s at %s\n", f.Check, f.Rule, f.SecretType, f.Placeholder, check.DescribeSecretLocation(f.Location))
		}
	}
	if a.blockUnsafeOutputKind("check", out.String()) {
		return 2
	}
	fmt.Print(out.String())
	if a.flagged() > 0 {
		return 1
	}
	return 0
}

func runReceipt(args []string) int {
	fs := flag.NewFlagSet("receipt", flag.ContinueOnError)
	tp := fs.String("transcript", "", "Claude Code session JSONL")
	ep := fs.String("events", "", "optional collector events.jsonl")
	shaFlag := fs.String("sha", "", "git commit SHA (default: git rev-parse HEAD)")
	keyPath := fs.String("key", "", "Ed25519 private key path (default: ~/.commitwit/key)")
	outPath := fs.String("out", "", "write receipt JSON to file (default: stdout)")
	secretsFlag := fs.Bool("secrets", secretsEnvEnabled(), "enable opt-in secret_exposure check (or set COMMITWIT_SECRETS=1)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *tp == "" {
		usage()
		return 2
	}
	a, err := analyzeWithKey(*tp, *ep, *secretsFlag, *keyPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "commitwit:", err)
		return 2
	}
	rep, evs, rawTranscript := a.rep, a.evs, a.raw
	sha, err := resolveSHA(*shaFlag)
	if err != nil {
		fmt.Fprintln(os.Stderr, "commitwit:", err)
		return 2
	}
	payload, err := receipt.Build(receipt.BuildInput{
		SecretFindings:  len(a.secrets.Findings),
		SecretNotes:     len(a.secrets.Notes),
		Report:          rep,
		Events:          evs,
		TranscriptBytes: rawTranscript,
		CommitSHA:       sha,
		ToolVersion:     version,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "commitwit:", err)
		return 2
	}
	pub, priv, err := receipt.LoadOrCreateKey(*keyPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "commitwit:", err)
		return 2
	}
	a.secrets.ExcludeValues(base64.StdEncoding.EncodeToString(pub))
	_, envBytes, err := receipt.Sign(payload, pub, priv)
	if err != nil {
		fmt.Fprintln(os.Stderr, "commitwit:", err)
		return 1
	}
	if a.blockUnsafeOutputKind("receipt", string(envBytes)) {
		return 2
	}
	if hits := receipt.ScanSecrets(string(envBytes)); len(hits) > 0 {
		fmt.Fprintln(os.Stderr, "commitwit: refusing to emit receipt: it contains a secret value")
		return 1
	}
	if *outPath != "" {
		if err := os.WriteFile(*outPath, append(envBytes, '\n'), 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "commitwit:", err)
			return 2
		}
		return 0
	}
	fmt.Println(string(envBytes))
	return 0
}

func runVerify(args []string) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	rp := fs.String("receipt", "", "receipt JSON file (or '-' for stdin; also accepts a card with an embedded receipt)")
	shaFlag := fs.String("sha", "", "expected git commit SHA")
	pubPath := fs.String("pubkey", "", "optional pinned Ed25519 public key PEM file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *rp == "" || strings.TrimSpace(*shaFlag) == "" {
		usage()
		return 2
	}
	var raw []byte
	var err error
	if *rp == "-" {
		raw, err = io.ReadAll(os.Stdin)
	} else {
		raw, err = os.ReadFile(*rp)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "commitwit:", err)
		return 2
	}
	if extracted, found, err := card.ExtractReceipt(string(raw)); err != nil {
		fmt.Fprintln(os.Stderr, "commitwit verify failed:", err)
		return 1
	} else if found {
		raw = extracted
	}

	var pinnedPub ed25519.PublicKey
	if *pubPath != "" {
		pinnedPub, err = receipt.LoadPublicKey(*pubPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, "commitwit:", err)
			return 2
		}
	}

	env, err := receipt.Verify(raw, *shaFlag, pinnedPub)
	if err != nil {
		fmt.Fprintln(os.Stderr, "commitwit verify failed:", err)
		return 1
	}
	fmt.Printf("verified receipt for %s (runs=%d findings=%d notes=%d)\n",
		env.Payload.CommitSHA, env.Payload.Counts.Runs, env.Payload.Counts.Findings, env.Payload.Counts.Notes)
	return 0
}

func runCard(args []string) int {
	fs := flag.NewFlagSet("card", flag.ContinueOnError)
	tp := fs.String("transcript", "", "Claude Code session JSONL")
	ep := fs.String("events", "", "optional collector events.jsonl")
	shaFlag := fs.String("sha", "", "git commit SHA (default: git rev-parse HEAD)")
	keyPath := fs.String("key", "", "Ed25519 private key path (default: ~/.commitwit/key)")
	receiptFile := fs.String("receipt", "", "optional pre-signed receipt JSON file")
	secretsFlag := fs.Bool("secrets", secretsEnvEnabled(), "enable opt-in secret_exposure check (or set COMMITWIT_SECRETS=1)")
	post := fs.Bool("post", false, "post or update PR comment via gh")
	pr := fs.Int("pr", 0, "PR number (required with --post)")
	repo := fs.String("repo", "", "optional GitHub repo owner/name for --post")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *tp == "" {
		usage()
		return 2
	}
	if *post && *pr <= 0 {
		fmt.Fprintln(os.Stderr, "commitwit: --post requires --pr <n>")
		return 2
	}
	a, err := analyzeWithKey(*tp, *ep, *secretsFlag, *keyPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "commitwit:", err)
		return 2
	}
	rep, evs, rawTranscript := a.rep, a.evs, a.raw

	var envBytes []byte
	if *receiptFile != "" {
		envBytes, err = os.ReadFile(*receiptFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, "commitwit:", err)
			return 2
		}
		if err := a.validateSuppliedReceipt(envBytes, *keyPath, *shaFlag); err != nil {
			if !errors.Is(err, errSuppliedAlreadyReported) {
				fmt.Fprintln(os.Stderr, "commitwit:", err)
			}
			return 2
		}
	} else {
		sha, err := resolveSHA(*shaFlag)
		if err != nil {
			fmt.Fprintln(os.Stderr, "commitwit:", err)
			return 2
		}
		payload, err := receipt.Build(receipt.BuildInput{
			SecretFindings:  len(a.secrets.Findings),
			SecretNotes:     len(a.secrets.Notes),
			Report:          rep,
			Events:          evs,
			TranscriptBytes: rawTranscript,
			CommitSHA:       sha,
			ToolVersion:     version,
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, "commitwit:", err)
			return 2
		}
		pub, priv, err := receipt.LoadOrCreateKey(*keyPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, "commitwit:", err)
			return 2
		}
		a.secrets.ExcludeValues(base64.StdEncoding.EncodeToString(pub))
		_, envBytes, err = receipt.Sign(payload, pub, priv)
		if err != nil {
			fmt.Fprintln(os.Stderr, "commitwit:", err)
			return 1
		}
	}

	cardRep, cardSecrets, cardNotes := a.scrubFields(rep, a.secrets.Findings, a.secrets.Notes)
	md := card.RenderWithSecrets(cardRep, cardSecrets, envBytes, cardNotes...)
	// Cards embed the receipt as base64, so also scan the receipt bytes themselves.
	if a.blockUnsafeOutputKind("card", md, string(envBytes)) {
		return 2
	}
	if err := card.CheckSize(md); err != nil {
		fmt.Fprintln(os.Stderr, "commitwit:", err)
		return 2
	}
	if !*post {
		fmt.Print(md)
		return 0
	}
	res, err := card.Post(*pr, *repo, md, nil)
	if err != nil {
		fmt.Fprintln(os.Stderr, "commitwit:", err)
		return 1
	}
	if res.Updated {
		fmt.Fprintf(os.Stderr, "commitwit: updated PR #%d comment %s\n", *pr, res.CommentID)
	} else {
		fmt.Fprintf(os.Stderr, "commitwit: posted comment to PR #%d\n", *pr)
	}
	return 0
}

func reason(s string) string {
	if s == "" {
		return ""
	}
	return " - " + s
}
