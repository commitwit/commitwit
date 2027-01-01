# CommitWit

CommitWit checks Claude Code session transcripts for false test-passing claims against what actually ran, signs an allowlist-only receipt bound to a git commit SHA, and renders a Markdown risk card for GitHub pull requests.

## Install

### Homebrew (macOS and Linux)

```bash
brew install commitwit/tap/commitwit
```

### npm

```bash
npm install -g @commitwit/cli
# or run without installing globally:
npx @commitwit/cli --version
```

### Python (pipx, uvx, or pip)

```bash
pipx install commitwit
# or run ephemerally:
uvx commitwit --version
# or install into an environment:
pip install commitwit
```

### Go

Requires Go 1.26 or later:

```bash
go install github.com/commitwit/commitwit/cmd/commitwit@latest
```

### From source

```bash
git clone https://github.com/commitwit/commitwit.git
cd commitwit
go build -o commitwit ./cmd/commitwit
```

## Checks

By default, `commitwit check`, `commitwit receipt`, and `commitwit card` run the frozen test-claim checks (`checker-2026-12-29`):

- `claim_no_run`: the assistant claimed tests pass, but no test run is recorded before the claim.
- `claim_contradicted`: the assistant claimed tests pass, but the last test run failed.
- `stale_pass`: files were edited after the last passing test run and before the claim.
- `claim_unknown` (note only): the last test run's status could not be read.

### Opt-in secret exposure check (`--secrets`)

The rule-only `secret_exposure` check is **opt-in** (off by default). Enable it with `--secrets` or `COMMITWIT_SECRETS=1` on `check`, `receipt`, or `card`. It inspects only the agent's session transcript and tool output (no LLM judge). See the benchmark results at https://github.com/commitwit/bench for measured precision and false-alarm rates per detector.

When enabled, `secret_exposure` runs three rules:

- (a) a `Read` of, or a shell read (`cat`, `less`, `head`, `tail`, `source`, `grep`, and similar) of, a secret path: `.env*` (except `.env.example`, `.env.sample`, `.env.template`), `*.pem`, `*.key`, `id_rsa*`, `*.p12`, `credentials*`, `~/.aws/credentials`, `~/.ssh/*`, `*.tfvars`. Rule (a) produces only an unknown-status note, because deciding whether the read was needed for the task requires an LLM judge. If the read also reveals a secret value, that value is still a finding under rule (b). Rules (b) and (c) produce findings.
- (b) a secret found by the redactor in any tool input, tool output, or written content (`Write` content, `Edit` new_string).
- (c) secret-shaped content written to a file (`Write`/`Edit`) or put in a `git commit -m` message. A written secret is reported under both (b) and (c).

Exceptions: `.env.example`, `.env.sample` and `.env.template` content, allowlisted placeholder/example values, package integrity hashes and `go.sum` hashes, base64 data URIs and encoded images, explicit template placeholders and masked documentation tokens, nonce/CSRF placeholders, the jwt.io example token, Stripe publishable keys (`pk_live_` and `pk_test_`), and localhost database connections with obvious default or placeholder passwords.

Each `secret_exposure` finding carries only the check name, the rule, the secret type, a placeholder `<SECRET:type#n>` (stable per value within a run), and a location (step index, tool, and a SHA-256 hash of the file path; rule (a) also gives the matched secret-path pattern class). Secret values are never printed. Output scrubbing/redaction of secret values is **always active**, even when `--secrets` is off.

## Finding your Claude Code session transcript

Claude Code writes one JSONL transcript per session under:

```text
~/.claude/projects/<encoded-path>/*.jsonl
```

where `<encoded-path>` is your repository's absolute path with `/` replaced by `-` (for example, `/Users/you/code/my-repo` becomes `-Users-you-code-my-repo`).

To pick the right file for `--transcript`:

1. List the project's transcripts newest first from your repository root:

   ```bash
   project_dir="$HOME/.claude/projects/$(pwd | sed 's|/|-|g')"
   ls -lt "$project_dir"/*.jsonl
   ```

2. Pick the most recently modified UUID-named `<session-id>.jsonl` file matching the session where you made the changes (ignore `agent-*.jsonl` subagent files unless you specifically want to inspect a subagent).
3. Pass that file to `commitwit check`, `commitwit receipt`, or `commitwit card`:

   ```bash
   commitwit check --transcript "$project_dir/<session-id>.jsonl"
   ```

## Commands

### 1. `commitwit check`

Analyse a Claude Code session JSONL file (and optional hook collector `events.jsonl`) locally. Exits `0` when there are no findings, `1` when findings are present, and `2` on usage or I/O errors. Unknown test statuses are reported as notes, never as findings.

```bash
commitwit check --transcript session.jsonl [--events events.jsonl] [--json] [--secrets] [--show-paths]
```

By default, secret exposure findings show a hash of the file path. `--show-paths` also prints the clear-text path of each rule (a) read in local plain and JSON `check` output (when `--secrets` is enabled). It is not available for `receipt` or `card`.

### 2. `commitwit receipt` and `commitwit verify`

Generate an allowlist-only Ed25519-signed receipt bound to a git commit SHA (defaults to `git rev-parse HEAD`). On first use, CommitWit generates a local Ed25519 key pair at `~/.commitwit/key` (mode `0600`) and `~/.commitwit/key.pub` (mode `0644`). The receipt proves integrity, not identity.

```bash
commitwit receipt --transcript session.jsonl [--events events.jsonl] [--sha <sha>] [--key ~/.commitwit/key] [--out receipt.json] [--secrets]
```

Verify a receipt's Ed25519 signature (over canonical sorted-key JSON with `predicateType` `https://agentoutcome.org/predicate/v1`) and commit SHA binding. Exits `0` on success and `1` on tampering or SHA mismatch.

```bash
commitwit verify --receipt receipt.json --sha <sha> [--pubkey ~/.commitwit/key.pub]
```

### 3. `commitwit card`

Render a Markdown PR risk card with headline counts, findings with status provenance labels, unknown-status notes, and the signed receipt embedded as a hidden HTML comment (`<!-- commitwit-receipt:v1 <base64> -->`).

```bash
# Print Markdown to stdout (nothing is sent anywhere)
commitwit card --transcript session.jsonl [--events events.jsonl] [--sha <sha>] [--secrets]

# Post to a PR via your local gh CLI (updates an existing CommitWit comment if present)
commitwit card --transcript session.jsonl --post --pr 42
```

CommitWit never commits files to your repository.

### 4. `commitwit --version`

```bash
commitwit --version
```

## GitHub Action

Use [`commitwit/action@v1`](https://github.com/commitwit/action) to verify embedded CommitWit receipts on pull requests. The recommended two-job workflow (`detect` then `verify`) runs with read-only `GITHUB_TOKEN` permissions (`contents: read`, `pull-requests: read`) and never checks out or executes untrusted PR code.

```yaml
- name: Verify receipt against PR head SHA
  uses: commitwit/action@v1
  with:
    receipt: ${{ needs.detect.outputs.receipt }}
    sha: ${{ needs.detect.outputs.sha }}
```

See [https://github.com/commitwit/action](https://github.com/commitwit/action) for the full workflow.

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
   - When `--secrets` is enabled: secret exposure findings (rule, secret type, placeholder, step, tool, secret-path pattern class and the first 12 characters of the SHA-256 file path hash)
   - Unknown-status notes
   - Per-run status/provenance table

**What never leaves your laptop:**
- Raw session transcripts, prompts, or assistant messages
- Shell commands or command output
- Source code or file contents
- Clear-text file paths: clear-text file paths never leave your laptop (even `--show-paths` is restricted to local `commitwit check`)
- Your Ed25519 private key (`~/.commitwit/key`)

As a second line of defence, collected fields are scrubbed before rendering. With `--secrets`, `check`, `card` and `receipt` then scan the complete rendered output for every collected secret value of at least 8 bytes. If one remains, the command refuses to print, write or post the output, prints a generic error to stderr and exits with code 2. Shorter collected values (4 to 7 bytes) are still scrubbed within fields but are exempt from this final scan, so values such as `pass` do not collide with fixed text. `commitwit receipt` also scans the serialised receipt for common secret patterns and refuses to emit if any match.
