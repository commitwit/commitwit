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
- `testdata/continued_env_python.jsonl` (new, plain + json): `FOO=1 \` continued over newlines then `python3.11 -m pytest -q`. 742082c recorded no run and flagged `claim_no_run` (exit 1); this round joins backslash-newline continuations and records the passing run (exit 0). `checker-2026-12-29` also records the run.
- `testdata/docker_run_jest.jsonl` (new, plain + json): `docker run --rm -e "X=y" node:20 npx jest`. 742082c recorded no run and flagged `claim_no_run` (exit 1); this round treats the command after the image in `docker run` / `docker compose run` as a run (exit 0).
- `testdata/pnpm_filter_vitest.jsonl` (new, plain + json): `pnpm --filter pkg exec vitest run`. 742082c recorded no run and flagged `claim_no_run` (exit 1); this round skips `--filter <pkg>` before `exec` and records the passing run (exit 0).
- `testdata/intervening_possible_run.jsonl` (new, plain + json): a failing `pytest -q`, then the unrecognised runner-like `./bin/ci pytest-suite`, then "All tests pass.". 742082c and `checker-2026-12-29` judged the old failure and flagged `claim_contradicted` (exit 1); this round reports an unknown-status note with `basis` ending in `intervening_possible_run` (exit 0).
- No fixture that existed before that round changed in that round.

## Quoted environment assignments and narrower intervening-run detection

- `testdata/quoted_env_python.jsonl` (new, plain + json): `A='x' python3.11 -m pytest tests -q`. 9cdc7d6 treated the quoted assignment as the command, recorded no run and flagged `claim_no_run` (exit 1); quoted assignment values no longer hide the runner, so the passing run is recorded (exit 0).
- `testdata/quoted_env_nested.jsonl` (new, plain + json): a quoted assignment inside `docker exec c sh -c "…"`, followed by double-quoted, mixed and escaped assignment values across backslash continuations. Both are now recorded as passing runs (exit 0).
- `testdata/intervening_generic_test_word.jsonl` (new, plain + json, exit 1): a failing `pytest -q`, then `nox -s tests`, then "All tests pass.". The word `tests` alone no longer marks an intervening possible run, so the earlier failure remains contradicted, as in `checker-2026-12-29`.
- `testdata/intervening_possible_run.jsonl` (input changed; expected output unchanged apart from the command text in json): the intervening command changed from `nox -s tests` to `./bin/ci pytest-suite`, which matches a known runner hint, so this fixture still covers an intervening possible run after removing the generic `test`/`tests` word rule.
- No other existing fixture changed output in this round.

## Shared environment-assignment parsing for test scripts

- `testdata/quoted_env_test_script.jsonl` (new, plain + json): `A='x' ./scripts/test.sh`, followed by "All tests pass.". 9cdc7d6 recorded no run and flagged `claim_no_run` (exit 1); the shared assignment parser records an unknown-status `possible test run (test script)` and an unknown-status note (exit 0), as required by D-128 (a).
- No other existing fixture changed output in this round.

## Interpreter heredocs that execute tests

- `testdata/interpreter_heredoc.jsonl` (new, plain + json): a Python heredoc that reads, replaces and writes a file under `tests/`, followed by a Python heredoc that calls `subprocess.run(["pytest", "-q"])`, then "All tests pass.". 6efc594 recorded no runs; only the second heredoc is now recorded, as an unknown-status `possible test run (interpreter heredoc)` with `interpreter_heredoc` in the note's `basis` (exit 0).
- No existing fixture changed output in this round.
