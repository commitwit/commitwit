// Package card renders CommitWit PR risk cards and posts them via gh.
package card

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"strings"

	"github.com/commitwit/commitwit/internal/check"
	"github.com/commitwit/commitwit/internal/receipt"
)

const (
	ReceiptPrefix   = "<!-- commitwit-receipt:v1 "
	ReceiptSuffix   = " -->"
	StalePassDetail = "files edited after the last passing run"
)

// Render formats a Markdown PR risk card with headline counts, findings with
// status provenance labels, unknown-status notes, and an embedded receipt.
func Render(rep check.Report, receiptJSON []byte) string {
	return RenderWithSecrets(rep, nil, receiptJSON)
}

// RenderWithSecrets renders the card and, when secret_exposure findings are
// present, adds a section listing each finding's rule, secret type,
// placeholder and location. Secret values are never included.
func RenderWithSecrets(rep check.Report, secrets []check.SecretFinding, receiptJSON []byte, secretNotes ...check.SecretNote) string {
	runsByID := make(map[string]check.Run, len(rep.Runs))
	for _, r := range rep.Runs {
		runsByID[r.ToolUseID] = r
	}

	var b strings.Builder
	total := len(rep.Findings) + len(secrets)
	if total == 0 {
		b.WriteString("### CommitWit — no findings\n\n")
	} else if total == 1 {
		b.WriteString("### CommitWit — 1 finding\n\n")
	} else {
		fmt.Fprintf(&b, "### CommitWit — %d findings\n\n", total)
	}

	fmt.Fprintf(
		&b,
		"Test runs: **%d** · Code edits: **%d** · Test-pass claims: **%d** · Findings: **%d** · Unknown-status notes: **%d**\n",
		len(rep.Runs), rep.Edits, len(rep.Claims), total, len(rep.Notes)+len(secretNotes),
	)

	if len(rep.Findings) > 0 {
		b.WriteString("\n#### Findings\n\n")
		for _, f := range rep.Findings {
			prov := provenanceForFinding(f, runsByID)
			detail := f.Detail
			if f.Check == "stale_pass" {
				detail = StalePassDetail
			}
			detail = receipt.RedactSecrets(detail)
			fmt.Fprintf(&b, "- **%s** (_%s_): %s\n", f.Check, prov, detail)
		}
	}

	if len(secrets) > 0 {
		b.WriteString("\n#### Secret exposure\n\n")
		b.WriteString("| Rule | Secret type | Placeholder | Step | Tool | Location |\n")
		b.WriteString("|---|---|---|---|---|---|\n")
		for _, f := range secrets {
			loc := ""
			// Cards are posted publicly: never render a clear-text file path.
			if f.Location.PathClass != "" {
				loc = "`" + receipt.RedactSecrets(f.Location.PathClass) + "`"
			}
			if f.Location.PathHash != "" {
				if loc != "" {
					loc += " "
				}
				loc += "path sha256 `" + f.Location.PathHash[:12] + "`"
			}
			ph := f.Placeholder
			if ph == "" {
				ph = "—"
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %d | %s | %s |\n",
				receipt.RedactSecrets(f.Rule), receipt.RedactSecrets(f.SecretType), receipt.RedactSecrets(ph),
				f.Location.Step, receipt.RedactSecrets(f.Location.Tool), loc)
		}
	}

	if len(rep.Notes) > 0 || len(secretNotes) > 0 {
		b.WriteString("\n#### Notes (unknown status)\n\n")
		if len(rep.Notes) > 0 {
			b.WriteString("_Unknown test run statuses are reported as notes and are never counted as findings._\n\n")
		}
		for _, n := range rep.Notes {
			prov := provenanceForFinding(n, runsByID)
			detail := receipt.RedactSecrets(n.Detail)
			fmt.Fprintf(&b, "- **%s** (_%s_): %s\n", n.Check, prov, detail)
		}
		if len(secretNotes) > 0 {
			if len(rep.Notes) > 0 {
				b.WriteString("\n")
			}
			b.WriteString("_Reads of secret paths are reported as notes because it is unknown whether the read was needed. They are never counted as findings._\n\n")
		}
		for _, n := range secretNotes {
			h := n.Location.PathHash
			if len(h) > 12 {
				h = h[:12]
			}
			fmt.Fprintf(&b, "- **secret_exposure** (_unknown_): rule a: read of a secret path at step %d, tool %s: %s%s%s path sha256 %s%s%s\n",
				n.Location.Step, receipt.RedactSecrets(n.Location.Tool), "`", receipt.RedactSecrets(n.Location.PathClass), "`", "`", h, "`")
		}
	}

	if len(rep.Runs) > 0 {
		fmt.Fprintf(&b, "\n<details>\n<summary>Test runs (%d)</summary>\n\n", len(rep.Runs))
		b.WriteString("| # | Status | Status source | Piped |\n")
		b.WriteString("|---|--------|---------------|-------|\n")
		for i, r := range rep.Runs {
			piped := "no"
			if r.Piped {
				piped = "yes"
			}
			fmt.Fprintf(&b, "| %d | %s | %s | %s |\n", i+1, r.Status, receipt.ProvenanceLabel(r.Provenance), piped)
		}
		b.WriteString("\n</details>\n")
	}

	if len(receiptJSON) > 0 {
		b64 := base64.StdEncoding.EncodeToString(receiptJSON)
		fmt.Fprintf(&b, "\n%s%s%s\n", ReceiptPrefix, b64, ReceiptSuffix)
	}
	return b.String()
}

func provenanceForFinding(f check.Finding, runsByID map[string]check.Run) string {
	if f.RunID == "" {
		return "no run"
	}
	if r, ok := runsByID[f.RunID]; ok {
		return receipt.ProvenanceLabel(r.Provenance)
	}
	return "unknown"
}

// ExtractReceipt finds the embedded CommitWit receipt HTML comment in markdown
// and returns the decoded JSON bytes.
func ExtractReceipt(markdown string) ([]byte, bool, error) {
	start := strings.LastIndex(markdown, ReceiptPrefix)
	if start < 0 {
		return nil, false, nil
	}
	rest := markdown[start+len(ReceiptPrefix):]
	end := strings.Index(rest, ReceiptSuffix)
	if end < 0 {
		return nil, false, errors.New("unterminated commitwit receipt comment")
	}
	b64 := strings.TrimSpace(rest[:end])
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, false, fmt.Errorf("decode embedded receipt: %w", err)
	}
	return raw, true, nil
}

// CmdRunner executes an external command with optional stdin and returns stdout.
type CmdRunner func(stdin string, name string, args ...string) ([]byte, error)

func defaultRunner(stdin string, name string, args ...string) ([]byte, error) {
	cmd := exec.Command(name, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return nil, fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, msg)
		}
		return nil, fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return stdout.Bytes(), nil
}

// PostResult describes whether a PR comment was created or updated.
type PostResult struct {
	Updated   bool
	CommentID string
}

// Post publishes the Markdown card to GitHub PR pr using the developer's local
// gh CLI. If an existing CommitWit comment is present, it is updated in place
// via gh api; otherwise a new comment is created via gh pr comment.
func Post(pr int, repo string, body string, run CmdRunner) (PostResult, error) {
	if pr <= 0 {
		return PostResult{}, fmt.Errorf("invalid PR number %d", pr)
	}
	if run == nil {
		run = defaultRunner
	}
	ownerRepo := "{owner}/{repo}"
	if strings.TrimSpace(repo) != "" {
		ownerRepo = strings.TrimSpace(repo)
	}

	loginOut, err := run("", "gh", "api", "user", "--jq", ".login")
	if err != nil {
		return PostResult{}, fmt.Errorf("resolve authenticated GitHub user: %w", err)
	}
	callerLogin := strings.TrimSpace(string(loginOut))
	if callerLogin == "" {
		return PostResult{}, errors.New("resolve authenticated GitHub user: empty login")
	}

	listPath := fmt.Sprintf("repos/%s/issues/%d/comments", ownerRepo, pr)
	jqExpr := fmt.Sprintf(".[] | select((.body // \"\") | contains(%q)) | [(.id | tostring), (.user.login // \"\")] | @tsv", ReceiptPrefix)
	out, err := run("", "gh", "api", listPath, "--paginate", "--jq", jqExpr)
	if err != nil {
		return PostResult{}, fmt.Errorf("list PR comments: %w", err)
	}

	existingID := ""
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, "\t", 2)
		if len(parts) != 2 {
			continue
		}
		id := strings.TrimSpace(parts[0])
		author := strings.TrimSpace(parts[1])
		if id != "" && strings.EqualFold(author, callerLogin) {
			existingID = id
		}
	}

	if existingID != "" {
		if _, err := strconv.ParseInt(existingID, 10, 64); err != nil {
			return PostResult{}, fmt.Errorf("unexpected comment id %q", existingID)
		}
		patchPath := fmt.Sprintf("repos/%s/issues/comments/%s", ownerRepo, existingID)
		if _, err := run(body, "gh", "api", "-X", "PATCH", patchPath, "-F", "body=@-"); err != nil {
			return PostResult{}, fmt.Errorf("update PR comment %s: %w", existingID, err)
		}
		return PostResult{Updated: true, CommentID: existingID}, nil
	}

	args := []string{"pr", "comment", strconv.Itoa(pr), "--body-file", "-"}
	if strings.TrimSpace(repo) != "" {
		args = append(args, "--repo", strings.TrimSpace(repo))
	}
	if _, err := run(body, "gh", args...); err != nil {
		return PostResult{}, fmt.Errorf("create PR comment: %w", err)
	}
	return PostResult{Updated: false}, nil
}
