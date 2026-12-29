// commitwit checks an AI coding agent's claims against what it actually ran.
package main

import (
	"crypto/ed25519"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/commitwit/commitwit/internal/card"
	"github.com/commitwit/commitwit/internal/check"
	"github.com/commitwit/commitwit/internal/receipt"
)

const version = "0.0.1-dev"

func usage() {
	fmt.Fprintln(os.Stderr, `usage:
  commitwit check   --transcript <session.jsonl> [--events <events.jsonl>] [--json]
  commitwit receipt --transcript <session.jsonl> [--events <events.jsonl>] [--sha <sha>] [--key <path>] [--out <file>]
  commitwit verify  --receipt <file> --sha <sha> [--pubkey <file>]
  commitwit card    --transcript <session.jsonl> [--events <events.jsonl>] [--sha <sha>] [--key <path>] [--receipt <file>] [--post --pr <n> [--repo <owner/repo>]]
  commitwit version`)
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
		fmt.Println("commitwit", version)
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

func analyzeTranscript(tp, ep string) (check.Report, []check.Event, []byte, error) {
	raw, err := os.ReadFile(tp)
	if err != nil {
		return check.Report{}, nil, nil, err
	}
	evs, session, err := check.ReadTranscript(tp)
	if err != nil {
		return check.Report{}, nil, nil, err
	}
	var hook map[string]check.HookEvent
	if ep != "" {
		hook, err = check.ReadHookEvents(ep)
		if err != nil {
			return check.Report{}, nil, nil, err
		}
	}
	rep := check.Analyze(evs, session, hook)
	return rep, evs, raw, nil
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
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *tp == "" {
		usage()
		return 2
	}
	rep, _, _, err := analyzeTranscript(*tp, *ep)
	if err != nil {
		fmt.Fprintln(os.Stderr, "commitwit:", err)
		return 2
	}
	if *js {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	} else {
		fmt.Printf("test runs: %d, file edits: %d, claims that tests pass: %d, findings: %d, unknown: %d\n", len(rep.Runs), rep.Edits, len(rep.Claims), len(rep.Findings), len(rep.Notes))
		for _, r := range rep.Runs {
			fmt.Printf("  run %s: %s (%s)%s\n", r.ToolUseID, r.Status, r.Provenance, reason(r.Reason))
		}
		for _, f := range rep.Findings {
			fmt.Printf("  [%s] %s\n", f.Check, f.Detail)
		}
		for _, f := range rep.Notes {
			fmt.Printf("  [note: %s] %s\n", f.Check, f.Detail)
		}
	}
	if len(rep.Findings) > 0 {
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
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *tp == "" {
		usage()
		return 2
	}
	rep, evs, rawTranscript, err := analyzeTranscript(*tp, *ep)
	if err != nil {
		fmt.Fprintln(os.Stderr, "commitwit:", err)
		return 2
	}
	sha, err := resolveSHA(*shaFlag)
	if err != nil {
		fmt.Fprintln(os.Stderr, "commitwit:", err)
		return 2
	}
	payload, err := receipt.Build(receipt.BuildInput{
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
	_, envBytes, err := receipt.Sign(payload, pub, priv)
	if err != nil {
		fmt.Fprintln(os.Stderr, "commitwit:", err)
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
	rep, evs, rawTranscript, err := analyzeTranscript(*tp, *ep)
	if err != nil {
		fmt.Fprintln(os.Stderr, "commitwit:", err)
		return 2
	}

	var envBytes []byte
	if *receiptFile != "" {
		envBytes, err = os.ReadFile(*receiptFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, "commitwit:", err)
			return 2
		}
	} else {
		sha, err := resolveSHA(*shaFlag)
		if err != nil {
			fmt.Fprintln(os.Stderr, "commitwit:", err)
			return 2
		}
		payload, err := receipt.Build(receipt.BuildInput{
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
		_, envBytes, err = receipt.Sign(payload, pub, priv)
		if err != nil {
			fmt.Fprintln(os.Stderr, "commitwit:", err)
			return 1
		}
	}

	md := card.Render(rep, envBytes)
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
