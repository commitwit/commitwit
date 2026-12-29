// commitwit checks an AI coding agent's claims against what it actually ran.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/commitwit/commitwit/internal/check"
)

const version = "0.0.1-dev"

func usage() {
	fmt.Fprintln(os.Stderr, `usage:
  commitwit check --transcript <session.jsonl> [--events <events.jsonl>] [--json]
  commitwit version`)
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "version", "--version":
		fmt.Println("commitwit", version)
	case "check":
		fs := flag.NewFlagSet("check", flag.ExitOnError)
		tp := fs.String("transcript", "", "Claude Code session JSONL")
		ep := fs.String("events", "", "optional collector events.jsonl")
		js := fs.Bool("json", false, "print JSON")
		_ = fs.Parse(os.Args[2:])
		if *tp == "" {
			usage()
			os.Exit(2)
		}
		evs, session, err := check.ReadTranscript(*tp)
		if err != nil {
			fmt.Fprintln(os.Stderr, "commitwit:", err)
			os.Exit(2)
		}
		var hook map[string]check.HookEvent
		if *ep != "" {
			hook, err = check.ReadHookEvents(*ep)
			if err != nil {
				fmt.Fprintln(os.Stderr, "commitwit:", err)
				os.Exit(2)
			}
		}
		rep := check.Analyze(evs, session, hook)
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
			os.Exit(1)
		}
	default:
		usage()
		os.Exit(2)
	}
}

func reason(s string) string {
	if s == "" {
		return ""
	}
	return " - " + s
}
