#!/usr/bin/env python3
"""Build platform-specific Python wheels bundling CommitWit Go binaries."""

import base64
import glob
import hashlib
import os
import sys
import zipfile
from pathlib import Path

TARGETS = [
    ("darwin",  "arm64", "macosx_11_0_arm64",       "commitwit",     True),
    ("darwin",  "amd64", "macosx_10_12_x86_64",     "commitwit",     True),
    ("linux",   "amd64", "manylinux2014_x86_64",    "commitwit",     True),
    ("linux",   "arm64", "manylinux2014_aarch64",   "commitwit",     True),
    ("windows", "amd64", "win_amd64",               "commitwit.exe", False),
    ("windows", "arm64", "win_arm64",               "commitwit.exe", False),
]

RUNNER_PY = '''"""Console script entry point for CommitWit."""
import os
import subprocess
import sys
from pathlib import Path


def main() -> None:
    exe = "commitwit.exe" if sys.platform == "win32" else "commitwit"
    bin_path = Path(__file__).resolve().parent / "bin" / exe
    if not bin_path.is_file():
        print(f"commitwit: bundled binary not found at {bin_path}", file=sys.stderr)
        sys.exit(1)
    if sys.platform == "win32":
        sys.exit(subprocess.call([str(bin_path), *sys.argv[1:]]))
    os.execv(str(bin_path), [str(bin_path), *sys.argv[1:]])
'''

MAIN_PY = '''from commitwit._runner import main

if __name__ == "__main__":
    main()
'''


def find_binary(distdir: Path, goos: str, goarch: str, exe: str) -> Path:
    pattern = str(distdir / f"commitwit_{goos}_{goarch}*" / exe)
    matches = sorted(glob.glob(pattern))
    if not matches:
        raise FileNotFoundError(f"missing goreleaser binary matching {pattern}")
    return Path(matches[0])


def record_hash(data: bytes) -> str:
    digest = hashlib.sha256(data).digest()
    return "sha256=" + base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def write_zip_entry(zf: zipfile.ZipFile, arcname: str, data: bytes, executable: bool = False) -> tuple[str, str, int]:
    zi = zipfile.ZipInfo(arcname, date_time=(2027, 1, 1, 0, 0, 0))
    zi.compress_type = zipfile.ZIP_DEFLATED
    mode = 0o755 if executable else 0o644
    zi.external_attr = (0o100000 | mode) << 16
    zf.writestr(zi, data)
    return (arcname, record_hash(data), len(data))


def build_wheel(version: str, distdir: Path, outdir: Path, repo_root: Path, goos: str, goarch: str, plat_tag: str, exe: str, is_posix: bool) -> Path:
    bin_path = find_binary(distdir, goos, goarch, exe)
    bin_bytes = bin_path.read_bytes()
    readme = (repo_root / "README.md").read_text(encoding="utf-8")
    license_bytes = (repo_root / "LICENSE").read_bytes()

    dist_info = f"commitwit-{version}.dist-info"
    wheel_name = f"commitwit-{version}-py3-none-{plat_tag}.whl"
    wheel_path = outdir / wheel_name

    metadata = (
        "Metadata-Version: 2.1\n"
        "Name: commitwit\n"
        f"Version: {version}\n"
        "Summary: Verify AI coding agent test claims and sign allowlist-only PR receipts\n"
        "Home-page: https://github.com/commitwit/commitwit\n"
        "License: Apache-2.0\n"
        "Project-URL: Homepage, https://github.com/commitwit/commitwit\n"
        "Project-URL: Repository, https://github.com/commitwit/commitwit\n"
        "Project-URL: Issues, https://github.com/commitwit/commitwit/issues\n"
        "Requires-Python: >=3.9\n"
        "Description-Content-Type: text/markdown\n"
        "\n"
        + readme
    )
    wheel_meta = (
        "Wheel-Version: 1.0\n"
        "Generator: commitwit-build-wheels\n"
        "Root-Is-Purelib: false\n"
        f"Tag: py3-none-{plat_tag}\n"
    )
    entry_points = "[console_scripts]\ncommitwit = commitwit._runner:main\n"
    init_py = f'__version__ = "{version}"\n'

    records: list[tuple[str, str, int]] = []
    with zipfile.ZipFile(wheel_path, "w") as zf:
        records.append(write_zip_entry(zf, "commitwit/__init__.py", init_py.encode("utf-8")))
        records.append(write_zip_entry(zf, "commitwit/__main__.py", MAIN_PY.encode("utf-8")))
        records.append(write_zip_entry(zf, "commitwit/_runner.py", RUNNER_PY.encode("utf-8")))
        records.append(write_zip_entry(zf, f"commitwit/bin/{exe}", bin_bytes, executable=is_posix))
        records.append(write_zip_entry(zf, f"{dist_info}/METADATA", metadata.encode("utf-8")))
        records.append(write_zip_entry(zf, f"{dist_info}/WHEEL", wheel_meta.encode("utf-8")))
        records.append(write_zip_entry(zf, f"{dist_info}/entry_points.txt", entry_points.encode("utf-8")))
        records.append(write_zip_entry(zf, f"{dist_info}/LICENSE", license_bytes))

        record_lines = [f"{name},{h},{size}" for name, h, size in records]
        record_lines.append(f"{dist_info}/RECORD,,")
        record_data = ("\n".join(record_lines) + "\n").encode("utf-8")
        write_zip_entry(zf, f"{dist_info}/RECORD", record_data)

    return wheel_path


def main() -> None:
    if len(sys.argv) < 3:
        sys.stderr.write("usage: build_wheels.py <version> <goreleaser-distdir> [outdir]\n")
        sys.exit(2)
    version = sys.argv[1].lstrip("v")
    distdir = Path(sys.argv[2]).resolve()
    outdir = Path(sys.argv[3]).resolve() if len(sys.argv) > 3 else distdir / "pypi"
    repo_root = Path(__file__).resolve().parents[2]
    outdir.mkdir(parents=True, exist_ok=True)

    for goos, goarch, plat_tag, exe, is_posix in TARGETS:
        whl = build_wheel(version, distdir, outdir, repo_root, goos, goarch, plat_tag, exe, is_posix)
        print(f"built {whl.name} ({whl.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
