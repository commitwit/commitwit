#!/usr/bin/env bash
set -euo pipefail

if [ $# -lt 2 ]; then
  echo "usage: $0 <version> <goreleaser-distdir> [outdir]" >&2
  exit 2
fi

VERSION="${1#v}"
DISTDIR="$(cd "$2" && pwd)"
mkdir -p "${3:-${DISTDIR}/npm}"
OUTDIR="$(cd "${3:-${DISTDIR}/npm}" && pwd)"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

PKG_DIR="${OUTDIR}/package"
rm -rf "${PKG_DIR}"
mkdir -p "${PKG_DIR}/bin" "${PKG_DIR}/binaries"

cp "${SCRIPT_DIR}/bin/commitwit.js" "${PKG_DIR}/bin/commitwit.js"
chmod +x "${PKG_DIR}/bin/commitwit.js"
cp "${SCRIPT_DIR}/README.md" "${PKG_DIR}/README.md"
cp "${REPO_ROOT}/LICENSE" "${PKG_DIR}/LICENSE"

copy_bin() {
  local goos="$1" goarch="$2" node_plat="$3" node_arch="$4" exe="$5"
  local found=""
  for d in "${DISTDIR}/commitwit_${goos}_${goarch}"*; do
    if [ -f "${d}/${exe}" ]; then
      found="${d}/${exe}"
      break
    fi
  done
  if [ -z "${found}" ]; then
    echo "error: missing goreleaser binary for ${goos}/${goarch} under ${DISTDIR}" >&2
    exit 1
  fi
  mkdir -p "${PKG_DIR}/binaries/${node_plat}-${node_arch}"
  cp "${found}" "${PKG_DIR}/binaries/${node_plat}-${node_arch}/${exe}"
  if [ "${node_plat}" != "win32" ]; then
    chmod +x "${PKG_DIR}/binaries/${node_plat}-${node_arch}/${exe}"
  fi
}

copy_bin darwin  amd64 darwin x64   commitwit
copy_bin darwin  arm64 darwin arm64 commitwit
copy_bin linux   amd64 linux  x64   commitwit
copy_bin linux   arm64 linux  arm64 commitwit
copy_bin windows amd64 win32  x64   commitwit.exe
copy_bin windows arm64 win32  arm64 commitwit.exe

cat > "${PKG_DIR}/package.json" <<EOF
{
  "name": "@commitwit/cli",
  "version": "${VERSION}",
  "description": "Verify AI coding agent test claims and sign allowlist-only PR receipts",
  "license": "Apache-2.0",
  "homepage": "https://github.com/commitwit/commitwit",
  "repository": {
    "type": "git",
    "url": "git+https://github.com/commitwit/commitwit.git"
  },
  "bugs": {
    "url": "https://github.com/commitwit/commitwit/issues"
  },
  "bin": {
    "commitwit": "bin/commitwit.js"
  },
  "files": [
    "bin/",
    "binaries/",
    "LICENSE",
    "README.md"
  ],
  "os": ["darwin", "linux", "win32"],
  "cpu": ["x64", "arm64"],
  "engines": {
    "node": ">=18"
  }
}
EOF

mkdir -p "${OUTDIR}"
(cd "${OUTDIR}" && npm pack "${PKG_DIR}" --pack-destination "${OUTDIR}")
echo "npm package built in ${OUTDIR}"
