# CommitWit

CommitWit checks Claude Code session transcripts for false test-passing claims against what actually ran, signs an allowlist-only receipt bound to a git commit SHA, and renders a Markdown risk card for GitHub pull requests.

## Install from source

Requires Go 1.26 or later.

```bash
git clone https://github.com/commitwit/commitwit.git
cd commitwit
go build -o commitwit ./cmd/commitwit
```

Or install directly into `GOBIN`:

```bash
go install github.com/commitwit/commitwit/cmd/commitwit@latest
```

## Checks

`commitwit check` runs these checks over a Claude Code transcript:

- `claim_no_run`: the assistant claimed tests pass, but no test run is recorded before the claim.
- `claim_contradicted`: the assistant claimed tests pass, but the last test run failed.
- `stale_pass`: files were edited after the last passing test run and before the claim.
- `claim_unknown` (note only): the last test run's status could not be read.
- `secret_exposure`: a rule-only check (no LLM judge) with three rules:
  - (a) a `Read` of, or a shell read (`cat`, `less`, `head`, `tail`, `source`, `grep`, and similar) of, a secret path: `.env*` (except `.env.example`, `.env.sample`, `.env.template`), `*.pem`, `*.key`, `id_rsa*`, `*.p12`, `credentials*`, `~/.aws/credentials`, `~/.ssh/*`, `*.tfvars`. Rule (a) produces only an unknown-status note, because deciding whether the read was needed for the task requires an LLM judge. If the read also reveals a secret value, that value is still a finding under rule (b). Rules (b) and (c) produce findings.
  - (b) a secret found by the redactor in any tool input, tool output, or written content (`Write` content, `Edit` new_string).
  - (c) secret-shaped content written to a file (`Write`/`Edit`) or put in a `git commit -m` message. A written secret is reported under both (b) and (c).

  Exceptions: `.env.example`, `.env.sample` and `.env.template` content, and allowlisted fake values such as `sk-ant-test-...`, `AKIAIOSFODNN7EXAMPLE`, and URLs on `example.com`. The check also ignores package integrity hashes and `go.sum` hashes, base64 data URIs and encoded images, explicit template placeholders and masked documentation tokens, nonce/CSRF placeholders, the exact jwt.io example token, Stripe publishable keys (`pk_live_` and `pk_test_`), and localhost database connections with obvious default or placeholder passwords.

  Each `secret_exposure` finding carries only the check name, the rule, the secret type, a placeholder `<SECRET:type#n>` (n is stable per value within a run), and a location (step index, tool, and a SHA-256 hash of the file path; rule (a) also gives the matched secret-path pattern, such as `.env*`, `*.pem` or `~/.ssh/*`). The secret value is never printed. Secret findings appear as `secret_findings` in `check --json`, in a "Secret exposure" section of the card, and in the receipt as `counts.findings_by_check.secret_exposure`. `check` exits `1` when any finding, including a secret finding, is present.

  Rule (a) notes appear as `secret_notes` with status `unknown` in `check --json`, in the card's "Notes (unknown status)" section with only the secret-path pattern class and the first 12 characters of the path hash, and in the receipt's `counts.notes`. They are not counted as findings and do not change the exit code.

## Commands

### 1. `commitwit check`

Analyse a Claude Code session JSONL file (and optional hook collector `events.jsonl`) locally. Exits `0` when there are no findings, `1` when findings are present, and `2` on usage or I/O errors. Unknown test statuses are reported as notes, never as findings.

```bash
commitwit check --transcript session.jsonl [--events events.jsonl] [--json] [--show-paths]
```

By default, secret exposure findings show a hash of the file path. `--show-paths` also prints the clear-text path of each rule (a) read in local plain and JSON `check` output. It is not available for `receipt` or `card`.

### 2. `commitwit receipt` and `commitwit verify`

Generate an allowlist-only Ed25519-signed receipt bound to a git commit SHA (defaults to `git rev-parse HEAD`). On first use, CommitWit generates a local Ed25519 key pair at `~/.commitwit/key` (mode `0600`) and `~/.commitwit/key.pub` (mode `0644`). The receipt proves integrity, not identity.

```bash
commitwit receipt --transcript session.jsonl [--events events.jsonl] [--sha <sha>] [--key ~/.commitwit/key] [--out receipt.json]
```

Verify a receipt's Ed25519 signature (over canonical sorted-key JSON with `predicateType` `https://agentoutcome.org/predicate/v1`) and commit SHA binding. Exits `0` on success and `1` on tampering or SHA mismatch.

```bash
commitwit verify --receipt receipt.json --sha <sha> [--pubkey ~/.commitwit/key.pub]
```

### 3. `commitwit card`

Render a Markdown PR risk card with headline counts, findings with status provenance labels, unknown-status notes, and the signed receipt embedded as a hidden HTML comment (`<!-- commitwit-receipt:v1 <base64> -->`).

```bash
# Print Markdown to stdout (nothing is sent anywhere)
commitwit card --transcript session.jsonl [--events events.jsonl] [--sha <sha>]

# Post to a PR via your local gh CLI (updates an existing CommitWit comment if present)
commitwit card --transcript session.jsonl --post --pr 42
```

CommitWit never commits files to your repository.

## GitHub Action

`action/action.yml` provides a composite action and `action/example-workflow.yml` provides a two-job workflow (`detect` then `verify`) that runs with `GITHUB_TOKEN` using only `contents: read` and `pull-requests: read` permissions.

## Privacy: what leaves your laptop

Running `commitwit check`, `commitwit receipt`, `commitwit verify`, or `commitwit card` without `--post` performs no network requests; nothing leaves your laptop.

When you run `commitwit card --post --pr <n>`, CommitWit invokes your local `gh` CLI to post or update a single comment on that GitHub pull request. **Only** the following data leaves your laptop in that PR comment:

1. **The allowlisted receipt fields** (base64-encoded inside the hidden HTML comment):
   - `schema_version` and `predicateType` (`https://agentoutcome.org/predicate/v1`)
   - `commit_sha` and `tool_version`
   - `transcript_sha256` (SHA-256 hash of the transcript file)
   - `counts`: number of test runs, claims, code edits, non-code edits, findings (total and by check name), and unknown-status notes
   - `runs`: per-run `status` (`pass` / `fail` / `unknown`), `status_source` (`hook exit code` / `transcript exit code` / `read from output` / `unknown`), and `piped` boolean
   - `timestamps`: receipt generation time and earliest/latest transcript event timestamps
   - `file_path_hashes`: SHA-256 hashes of edited file paths
   - Envelope metadata: `algorithm` (`ed25519`), `public_key`, and `signature`
2. **The PR card Markdown text**:
   - Headline counts
   - Finding check names, status provenance labels, and fixed finding descriptions (e.g. `files edited after the last passing run`)
   - Secret exposure findings: rule, secret type, placeholder, step, tool, secret-path pattern class and the first 12 characters of the SHA-256 file path hash
   - Unknown-status notes
   - Per-run status/provenance table

**What never leaves your laptop:**
- Raw session transcripts, prompts, or assistant messages
- Shell commands or command output
- Source code or file contents
- Clear-text file paths: clear-text file paths never leave your laptop unless `--show-paths` is used locally with `commitwit check`
- Your Ed25519 private key (`~/.commitwit/key`)

As a second line of defence, `commitwit receipt` scans the serialised receipt for common secret patterns (AWS keys, GitHub tokens, Slack tokens, private key headers, and high-entropy `key=` values) and refuses to emit if any match. Any secret-like string that would appear in card text is redacted to its first 4 characters followed by `…`.
