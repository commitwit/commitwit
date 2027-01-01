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

By default, `commitwit check`, `commitwit receipt`, and `commitwit card` run the test-claim checks in v0.1.2:

- `claim_no_run`: the assistant claimed tests pass, but no test run is recorded before the claim.
- `claim_contradicted`: the assistant claimed tests pass, but the last test run failed.
- `stale_pass`: files were edited after the last passing test run and before the claim.
- `claim_unknown` (note only): the last test run's status could not be read (including possible test commands that could not be confidently parsed).

The benchmark table, to be published at https://github.com/commitwit/bench, will report results for v0.1.0 (`checker-2026-12-29`), v0.1.1 (`d3b39e8`), and v0.1.2. As a regression gate, CI runs `scripts/identity-check.sh`, which checks every public `testdata` fixture against the committed v0.1.2 expectations in `scripts/identity-expected/` and prints any informational diff against `checker-2026-12-29` (documented in `scripts/identity-expected/CHANGES.md`).

### Opt-in secret exposure check (`--secrets`)

The rule-only `secret_exposure` check is **opt-in** (off by default). Enable it with `--secrets` or `COMMITWIT_SECRETS=1` on `check`, `receipt`, or `card`. It inspects only the agent's session transcript and tool output (no LLM judge). The benchmark results, to be published at https://github.com/commitwit/bench, will give measured precision and false-alarm rates per detector.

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

where `<encoded-path>` is your repository's absolute path with `/`, `_`, and `.` replaced by `-` (for example, `/Users/you/my_work/v1.0/my-repo` becomes `-Users-you-my-work-v1-0-my-repo`).

To pick the right file for `--transcript`:

1. List `~/.claude/projects` and pick the directory matching your repository path, or compute it from your repository root:

   ```bash
   ls ~/.claude/projects
   project_dir="$HOME/.claude/projects/$(pwd | sed 's|[/_.]|-|g')"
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

**Local JSON output:** without `--secrets` or `--show-paths`, `check --json` is local output. It includes the session ID, tool-use IDs, shell commands and assistant claims. Only specific secret patterns are redacted in this mode, so it may include raw values from the transcript. Do not paste it publicly.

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

The renderer limits cards to 50 rows per section and normally keeps the card within 60,000 bytes. If the final card, including the embedded receipt, exceeds 65,000 bytes, both printing and `--post` refuse with exit code 2.

`card --receipt <file>` accepts a previously generated receipt only if it is strictly valid and its signature verifies against the key selected by `--key` (or the default key). If `--sha` is also given, the receipt must match that commit. The supplied receipt is also scanned for secrets. A failed check exits with code 2.

`card --receipt <file>` verifies the receipt's signature against your local signing key: `~/.commitwit/key` by default, or the private key selected by `--key`. Building a card from a receipt therefore needs that private key. Someone holding only the receipt can't build a card, but can run `commitwit verify --receipt receipt.json --sha <sha>` without the private key.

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

The example workflow selects the latest receipt marker authored by the PR author whose receipt matches the PR head SHA. Markers from non-authors or for earlier commits are ignored, and if no matching receipt for the head SHA exists, verification skips with a notice rather than failing. The workflow exits with code 1 only when a PR-author receipt for the head SHA fails verification.

## Limits

- **PR author only in CI verification:** the example GitHub Action workflow verifies only receipts commented by the PR author. Cards posted on PRs opened by bots or commits pushed by teammates are skipped rather than verified.
- **`card --post` needs a user `gh` token:** posting a PR card via `commitwit card --post --pr <n>` requires your local authenticated `gh` CLI (a user token), not a workflow `GITHUB_TOKEN`.
- **Whole session file is scored:** `commitwit check`, `receipt`, and `card` analyse the entire session JSONL file you pass to `--transcript`, not just the most recent turn.
- **Subagent runs are not seen:** when you check a top-level `<session-id>.jsonl` transcript, test runs that occurred inside separate `agent-*.jsonl` subagent transcripts are not included.
- **Wrapped commands:** CommitWit looks through `bash -c`, `sh -c`, `zsh -c` (the inner string is parsed recursively), `docker exec`, `docker compose exec` / `docker-compose exec`, `noglob`, `env`, `command`, `time`, `nohup`, `exec`, `nice`, `timeout`, `sudo`, and `uv`/`poetry`/`pipenv`/`pdm`/`hatch`/`rye run`, and examines every segment of a compound command (`&&`, `;`, `||`, newlines, `( ... )`, `{ ...; }`, `if`/`then`, `for`/`do`). It also reads heredoc scripts fed to a shell. Environment assignments before a command or inside a wrapper are removed only when the variable name and the first `=` are unquoted; the value may be quoted, as in `A='x' ./scripts/test.sh`. A command that looks like a test run but cannot be parsed confidently (for example `eval`, `xargs`, a test script such as `./run_tests.sh`, or `make test-unit`) is recorded as a run with unknown status, never as "no run".
- **Interpreter heredocs:** a heredoc fed to the standard input of Python, Node, Ruby or Perl is recorded as an unknown-status possible run only if it calls a test runner or test script. A shell heredoc is a run if one of its lines invokes a runner or test script. Heredocs that only read, replace or write files, or that write data through `cat` or `tee`, are not runs.
- **Wrapper depth cap:** shell wrappers nested more than 8 levels deep are not parsed further. If the remaining text names a test runner, it is recorded as a run with unknown status.
- **Non-run flags:** a runner invoked with `--collect-only`, `--co`, `--collectOnly`, `--version`, `-V`, `-h`, `--help`, `--list`, `-list`, `--listTests`, `--list-tests`, `--listtests`, `--dry-run`, `--dryrun` or `--showConfig` (including `go test -list` and `cargo test -- --list`) only lists, prints or inspects, so it is not counted as a test run.
- **Local diagnostics:** `check --json` adds a `basis` list to each finding and unknown-status note, naming why the judged run was chosen (`last_run_before_claim`, `interpreter_heredoc` for a newly detected interpreter heredoc, and `last_run_recognised_v010` or `wrapped_run_new_in_v012`) and how its status was derived (`status_from_exit_code`, `status_from_output_summary` or `status_unknown`). `basis` is local output only; it is never part of a receipt or a card. If a Bash command between the judged run and the claim matches v0.1.0's runner pattern or a known test-runner hint but was not recorded as a run, the claim is reported as unknown (never contradicted or stale) and `basis` includes `intervening_possible_run`. The words `test` or `tests` alone (for example `nox -s tests`) do not make a command a possible test runner. Commands that only mention a runner, such as `pip install pytest`, `grep`, `echo`, `command -v`, or a heredoc written to a file, do not count. This includes such mentions inside wrappers such as `noglob bash -c 'grep pytest README.md'` and `for` loops whose body only mentions a runner.

See [https://github.com/commitwit/action](https://github.com/commitwit/action) for the full workflow.

## Privacy

Runs on your machine, with no CommitWit server. CommitWit commits nothing to your repo. The PR card and its signed receipt carry counts, statuses, check names, session timestamps, the commit SHA and tool version, your public signing key, and unsalted hashes of file paths and of the session transcript (with --secrets, also tool names, secret types and step numbers), never your code, commands or output.

Running `commitwit check`, `commitwit receipt`, `commitwit verify`, or `commitwit card` without `--post` performs no network requests; nothing leaves your laptop.

When you run `commitwit card --post --pr <n>`, CommitWit invokes your local `gh` CLI to post or update a single comment on that GitHub pull request. **Only** the following data leaves your laptop in that PR comment:

1. **The allowlisted receipt fields** (base64-encoded inside the hidden HTML comment; encoding is not encryption):

   Envelope:
   - `algorithm`: the signature algorithm, Ed25519.
   - `predicateType`: the receipt format identifier (`https://agentoutcome.org/predicate/v1`).
   - `public_key`: the public half of the key that signed the receipt.
   - `signature`: the Ed25519 signature over the canonical payload.
   - `payload`: the signed body containing the fields below.

   Payload:
   - `schema_version`: the version of the payload schema.
   - `predicateType`: the same receipt format identifier, repeated inside the signed payload.
   - `commit_sha`: the git commit to which the receipt is bound.
   - `tool_version`: the version of CommitWit that generated the receipt.
   - `transcript_sha256`: the unsalted SHA-256 hash of the transcript file. Anyone holding a transcript can hash it and confirm whether it is the one used.
   - `counts.runs`: the number of test runs recorded.
   - `counts.claims`: the number of statements that tests pass.
   - `counts.edits`: the number of code edits.
   - `counts.non_code_edits`: the number of edits to docs and other non-code files.
   - `counts.findings`: the total number of findings.
   - `counts.notes`: the number of unknown-status notes.
   - `counts.findings_by_check`: the number of findings for each check name.
   - `runs[].status`: the result of each test run: `pass`, `fail` or `unknown`.
   - `runs[].status_source`: where that result came from: hook exit code, transcript exit code, read from output, or unknown.
   - `runs[].piped`: whether the test output was sent through a pipe.
   - `timestamps.generated_at`: when the receipt was generated.
   - `timestamps.first_event`: the earliest timestamp in the session transcript, if present.
   - `timestamps.last_event`: the latest timestamp in the session transcript, if present.
   - `file_path_hashes`: SHA-256 hashes of edited file paths. These hashes are **unsalted**, so anyone who guesses a path can hash the guess and confirm whether it matches.

2. **What the PR card renders visibly**:
   - Headline and total number of findings: a summary of the card.
   - Counts: test runs, code edits, test-pass claims, findings and unknown-status notes, using the full counts even when rows are omitted.
   - Findings: each finding's check name, the source of the related test-run status, and a description of the finding.
   - With `--secrets`, secret exposure rows: the rule, secret type, placeholder (never the secret value), step number, tool name, secret-path pattern class and the first 12 characters of the unsalted file path hash.
   - Unknown-status notes: the note's check name, status source and description, including the reason the test status is unknown.
   - With `--secrets`, secret-path read notes: the fixed check name `secret_exposure`, the fixed label `rule a`, the step number, tool name, secret-path pattern class and the first 12 characters of the unsalted file path hash. Each note begins ``- **secret_exposure** (_unknown_): rule a: read of a secret path at step`` in Markdown, which renders as **secret_exposure** (_unknown_): rule a: read of a secret path at step….
   - Test runs table: the run number, status, source of that status, and whether the run was piped.
   - Omission and truncation notes: how many rows were omitted, or that the card was shortened to fit the size limit.

**What never leaves your laptop:**
- Raw session transcripts, prompts, or assistant messages
- Shell commands or command output
- Source code or file contents
- Clear-text file paths: clear-text file paths never leave your laptop (even `--show-paths` is restricted to local `commitwit check`)
- Your Ed25519 private key (`~/.commitwit/key`)

As a second line of defence, collected fields are scrubbed before rendering. With `--secrets`, `check`, `card` and `receipt` then scan the complete rendered output for every collected secret value of at least 8 bytes. If one remains, the command refuses to print, write or post the output, prints the source category of the match (never the secret value) to stderr, and exits with code 2. Shorter collected values (4 to 7 bytes) are still scrubbed within fields but are exempt from this final scan, so values such as `pass` do not collide with fixed text. `commitwit receipt` also scans the serialised receipt for common secret patterns and refuses to emit if any match.
