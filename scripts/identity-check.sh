#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(git rev-parse --show-toplevel)"
FROZEN_TAG="checker-2026-12-29"

TMPDIR="$(mktemp -d)"
WT_DIR="${TMPDIR}/frozen-wt"
cleanup() {
  git -C "${REPO_ROOT}" worktree remove --force "${WT_DIR}" >/dev/null 2>&1 || true
  rm -rf "${TMPDIR}"
}
trap cleanup EXIT

git -C "${REPO_ROOT}" worktree add --detach "${WT_DIR}" "${FROZEN_TAG}" >/dev/null 2>&1

FROZEN_BIN="${TMPDIR}/commitwit-frozen"
CURRENT_BIN="${TMPDIR}/commitwit-current"

(cd "${WT_DIR}" && go build -o "${FROZEN_BIN}" ./cmd/commitwit)
(cd "${REPO_ROOT}" && go build -o "${CURRENT_BIN}" ./cmd/commitwit)

# Ensure COMMITWIT_SECRETS is unset so default behaviour is tested.
unset COMMITWIT_SECRETS

count=0
for f in "${REPO_ROOT}"/testdata/*.jsonl "${REPO_ROOT}"/testdata/secrets/*.jsonl; do
  [ -f "${f}" ] || continue
  rel="${f#${REPO_ROOT}/}"
  for mode in plain json; do
    extra=()
    if [ "${mode}" = "json" ]; then
      extra=(--json)
    fi

    set +e
    "${FROZEN_BIN}" check --transcript "${f}" "${extra[@]}" > "${TMPDIR}/frozen.out" 2> "${TMPDIR}/frozen.err"
    rc_frozen=$?
    "${CURRENT_BIN}" check --transcript "${f}" "${extra[@]}" > "${TMPDIR}/current.out" 2> "${TMPDIR}/current.err"
    rc_current=$?
    set -e

    if [ "${rc_frozen}" -ne "${rc_current}" ]; then
      echo "FAIL (${rel}, ${mode}): exit code mismatch: frozen=${rc_frozen} current=${rc_current}" >&2
      exit 1
    fi
    if ! cmp -s "${TMPDIR}/frozen.out" "${TMPDIR}/current.out"; then
      echo "FAIL (${rel}, ${mode}): stdout differs from ${FROZEN_TAG}:" >&2
      diff -u "${TMPDIR}/frozen.out" "${TMPDIR}/current.out" >&2 || true
      exit 1
    fi
    count=$((count + 1))
  done
done

echo "identity-check: OK (${count} comparisons byte-identical to ${FROZEN_TAG})"
