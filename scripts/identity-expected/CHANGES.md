# Identity Check Expectations (v0.1.2 / D-128)

`scripts/identity-check.sh` verifies every fixture in `testdata/` and `testdata/secrets/` (in both `plain` and `json` modes, including exit codes) against the committed expectations in `scripts/identity-expected/`. It also prints any diff against `checker-2026-12-29` for information.

## Changes vs `checker-2026-12-29`

- All 24 pre-existing fixtures (`testdata/*.jsonl` and `testdata/secrets/*.jsonl`): unchanged (byte-identical stdout and exit codes in both `plain` and `json` modes).
- `testdata/wrapped_runner.jsonl` (new in v0.1.2, plain + json, exit 1 -> 0): v0.1.2 recursively parses `bash -c 'pytest -q'` and records the passing run instead of flagging `claim_no_run`.
- `testdata/piped_passed.jsonl` (new in v0.1.2, json only, exit 0 -> 0): v0.1.2 reads the pass summary symmetrically through `2>&1 | tail -5` (plain matches `checker-2026-12-29`; JSON prints unescaped `2>&1` rather than `2\u003e\u00261`).
