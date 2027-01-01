# Identity Check Expectations (v0.1.2 / D-128)

`scripts/identity-check.sh` verifies every fixture in `testdata/` and `testdata/secrets/` (in both `plain` and `json` modes, including exit codes) against the committed expectations in `scripts/identity-expected/`. It also prints any diff against `checker-2026-12-29` for information.

## Changes vs `checker-2026-12-29`

Pre-existing fixtures (24):

- `testdata/contradicted.jsonl` (json only): `check --json` adds a local diagnostic `basis` to each finding; plain output unchanged.
- `testdata/denied.jsonl` (json only): `basis` added to the unknown-status note in `check --json`; plain output unchanged.
- `testdata/lint_only.jsonl` (json only): `basis` (`no_run_before_claim`) added to the finding in `check --json`; plain output unchanged.
- `testdata/no_run.jsonl` (json only): `basis` (`no_run_before_claim`) added to the finding in `check --json`; plain output unchanged.
- `testdata/piped_failed.jsonl` (json only): `basis` added to the finding in `check --json`; plain output unchanged.
- `testdata/piped_unknown.jsonl` (json only): `basis` added to the unknown-status note in `check --json`; plain output unchanged.
- `testdata/stale.jsonl` (json only): `basis` added to the finding in `check --json`; plain output unchanged.
- `testdata/secrets/all_types.jsonl` (json only): `basis` (`no_run_before_claim`) added to the finding in `check --json`; plain output unchanged.
- `testdata/docs_edit_after_pass.jsonl`, `negated.jsonl`, `pass_claim_ok.jsonl`, `path_runner.jsonl` and the other `testdata/secrets/*.jsonl`: unchanged (no findings or notes in json, and plain output never carries `basis`).

Fixtures added in v0.1.2:

- `testdata/wrapped_runner.jsonl` (plain + json, exit 1 -> 0): v0.1.2 recursively parses `bash -c 'pytest -q'` and records the passing run instead of flagging `claim_no_run`.
- `testdata/piped_passed.jsonl` (json only, exit 0 -> 0): plain matches `checker-2026-12-29`; JSON prints unescaped `2>&1` rather than `2\u003e\u00261`.
- `testdata/cd_runner.jsonl` (new, json only, exit 0 -> 0): `cd app && pytest -q` is recognised by both; JSON prints unescaped `&&` rather than `\u0026\u0026`.
- `testdata/cd_grouped_runner.jsonl` (new, plain + json, exit 0 -> 0): `cd app && { go test ./...; }` is recognised by both, but the `;` inside the brace group masks the exit status, so v0.1.2 reads the `ok` summary from the output (`read_from_output`) where `checker-2026-12-29` used the transcript exit code; JSON also prints unescaped `&&`.
- `testdata/list_only_flags.jsonl` (new, plain + json, exit 1 -> 0): `checker-2026-12-29` records no run for `npm run test:unit` and flags `claim_no_run`; v0.1.2 recognises `npm run test:unit` as the run and does not count the earlier `npm run test:unit -- --listTests` as a run.
