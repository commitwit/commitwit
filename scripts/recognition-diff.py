#!/usr/bin/env python3
"""Differential run-recognition harness: v0.1.0 (8823bc7) and v012-prerewrite-dfbfb2c (dfbfb2c) vs current.

Generates synthetic command strings (prefix/chaining forms x runners x wrappers),
including quoted environment assignments before runners and test scripts, and
compares both recognised runs and possible/unknown runs. The previous build is
resolved from v012-prerewrite-dfbfb2c or refs/original. Intended non-run flags (c)
are reported separately.

Usage: scripts/recognition-diff.py [--v010-ref 8823bc7] [--previous-ref v012-prerewrite-dfbfb2c]
Uses only synthetic transcripts written to a temporary directory.
"""
import argparse, itertools, json, os, shlex, shutil, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor
from collections import Counter

PREFIXES = [
    ("none", "{r}"),
    ("cd &&", "cd dir && {r}"),
    ("cd ;", "cd dir; {r}"),
    ("cd newline", "cd dir\n{r}"),
    ("pushd &&", "pushd sub && {r}"),
    ("source &&", "source .venv/bin/activate && {r}"),
    (". &&", ". .venv/bin/activate && {r}"),
    ("export &&", "export CI=1 && {r}"),
    ("VAR=x", "VAR=x {r}"),
    ("subshell", "(cd dir && {r})"),
    ("brace group", "{ {r}; }"),
    ("brace group cd", "{ cd dir && {r}; }"),
    ("set -e ;", "set -e; {r}"),
    ("set -euo ;", "set -euo pipefail\n{r}"),
    ("time", "time {r}"),
    ("multi &&", "cd a && npm ci && {r} && echo done"),
    ("multi ;", "cd a; ls; {r}; echo done"),
    ("|| chain", "{r} || echo failed"),
    ("newline script", "cd a\nexport CI=1\n{r}\necho done"),
    ("cd && pipe", "cd dir && {r} 2>&1 | tail -20"),
    ("if/then", "if [ -d tests ]; then {r}; fi"),
    ("for/do", "for i in 1 2; do {r}; done"),
    ("quoted cd", 'cd "my dir" && {r}'),
    ("env continuation", "FOO=1 \\\n  BAR=2 \\\n  {r}"),
    ("cd && continuation", "cd dir && \\\n  {r}"),
]
RUNNERS = [
    "pytest -q", "python -m pytest", "python3 -m unittest", "go test ./...", "npm test",
    "npm run test", "cargo test", "yarn test", "pnpm test", "npx jest", "jest", "vitest run",
    "python3.11 -m pytest", "python3.12 -m unittest", "bundle exec rspec", "mvn test", "./gradlew test", "make test", "dotnet test", "mix test", "phpunit",
]
WRAPPERS = [
    ("plain", "{r}"),
    ("bash -c", "bash -c '{r}'"),
    ("sh -c", 'sh -c "{r}"'),
    ("docker compose exec", "docker compose exec app {r}"),
    ("docker exec", "docker exec c1 {r}"),
    ("noglob", "noglob {r}"),
    ("docker run", 'docker run --rm -e "X=y" node:20 {r}'),
    ("docker compose run", 'docker compose run --rm -e "X=y" app {r}'),
    ("docker exec -e", 'docker exec -e "X=y" c1 {r}'),
    ("pnpm --filter exec", "pnpm --filter pkg exec {r}"),
    ("pnpm -r exec", "pnpm -r exec {r}"),
]

# Extra package-manager workspace forms, combined with every prefix.
WORKSPACE_FORMS = [
    "pnpm --filter x test",
    "pnpm --filter x run test",
    "npm --workspace x test",
    "npm -w x test",
    "yarn workspace x test",
]
# Quoted environment assignments are generated separately so they can be placed
# both inside and outside shell -c strings with correct quoting.
QUOTED_ASSIGNMENTS = [
    ("single-quoted env", "A='x'"),
    ("single-quoted env with space", "A='a b'"),
    ("double-quoted env", "A=\"x y\""),
    ("mixed-quoted env", "A=pre\"q\"post"),
    ("mixed single and double quotes", "A='a'\"b\"c"),
    ("escaped quote env", "A=it\\'s"),
    ("escaped double quote env", "A=\"say \\\"hi\\\"\""),
    ("empty quoted env", "A=''"),
    ("quoted operators in env", "A='a;b && c>d'"),
]


def double_quote(s):
    return '"' + "".join("\\" + c if c in '\\"$\x60' else c for c in s) + '"'


def quoted_env_cases():
    runners = ["python3.11 -m pytest tests -q", "pytest -q", "npx jest", "go test ./...", "npm test"]
    for (name, assign), runner in itertools.product(QUOTED_ASSIGNMENTS, runners):
        inner = assign + " " + runner
        continued = assign + " \\\n  B=\"two words\" \\\n  " + runner
        yield name, "plain", "", inner
        yield name, "plain", "", "cd /app && " + inner
        yield name, "continuation", "", continued
        yield name, "sh -c", "", "sh -c " + double_quote(inner)
        yield name, "bash -c", "", "bash -c " + shlex.quote(inner)
        yield name, "docker exec sh -c", "", "docker exec c sh -c " + double_quote("cd /app && " + inner)
        yield name, "brace group", "", "{ cd /app && " + inner + "; }"


def possible_script_cases():
    scripts = [
        "./scripts/test.sh", "scripts/run_tests.sh", "bash scripts/run_tests.sh",
        "python3 scripts/test_runner.py", "./run-tests.sh --verbose",
    ]
    wrappers = [
        ("plain", "{r}"),
        ("time", "time {r}"),
        ("timeout", "timeout 5 {r}"),
        ("env", "env {r}"),
        ("sudo", "sudo {r}"),
        ("noglob", "noglob {r}"),
        ("docker exec", "docker exec c {r}"),
        ("uv run", "uv run {r}"),
        ("pnpm exec", "pnpm exec {r}"),
        ("xargs", "xargs {r}"),
        ("eval", "eval {r}"),
        ("shell", "bash -c {q}"),
        ("wrapped shell", "noglob bash -c {q}"),
        ("brace group", "{{ {r}; }}"),
        ("for loop", "for i in 1; do {r}; done"),
    ]
    assignments = [("", "")] + QUOTED_ASSIGNMENTS
    for (name, assign), script, (wrapper, form) in itertools.product(assignments, scripts, wrappers):
        inner = (assign + " " if assign else "") + script
        if wrapper == "eval":
            inner = shlex.quote(inner)
        cmd = form.format(r=inner, q=shlex.quote(inner))
        yield "possible script" + (": " + name if name else ""), wrapper, "", cmd

    # Assignments outside the wrapper, multiple assignments and deep nesting.
    for name, assign in QUOTED_ASSIGNMENTS:
        for wrapper in ["time", "env", "docker exec c", "bash"]:
            inner = wrapper + (" ./scripts/test.sh")
            yield "possible script: " + name, "outside " + wrapper, "", assign + " " + inner
        inner = assign + ' B="two words" ./scripts/test.sh'
        yield "possible script: " + name, "multiple", "", "cd /app && " + inner
    for assign in ["", "A='x' ", 'A="x y" ']:
        deep = assign + "./scripts/test.sh"
        for _ in range(10):
            deep = "bash -c " + double_quote(deep)
        yield "possible script: depth cap", "nested shells", "", deep
        deep = assign + "pytest -q"
        for _ in range(10):
            deep = "bash -c " + double_quote(deep)
        yield "possible script: depth cap", "nested shells", "", deep


def heredoc_command(interpreter, body):
    return interpreter + " <<'CW_EOF'\n" + body + "\nCW_EOF"


def interpreter_heredoc_cases():
    """Yield (command, expected): expected is 'unknown', 'run' or 'none'."""
    positive = []
    for interp in ("python", "python -", "python3", "python3 -", "python3.11 -", "python3.12", "python3 -u -"):
        for fn in ("run", "call", "check_call", "check_output", "Popen"):
            positive.append(("unknown", heredoc_command(interp, "import subprocess\nsubprocess." + fn + '(["pytest", "-q"])')))
        for call in (
            'os.system("pytest -q")',
            'os.popen("go test ./...").read()',
            'subprocess.run(["./scripts/test.sh"])',
            'subprocess.run([sys.executable, "-m", "pytest"])',
            'subprocess.run(\n    ["npm", "test"],\n    check=True,\n)',
        ):
            positive.append(("unknown", heredoc_command(interp, "import os, subprocess, sys\n" + call)))
    for interp in ("node", "node -"):
        for call in (
            'require("child_process").execSync("npm test")',
            'child_process.exec("pytest -q")',
            'child_process.spawn("./run_tests.sh", [])',
        ):
            positive.append(("unknown", heredoc_command(interp, "const child_process = require('child_process');\n" + call)))
    for interp in ("ruby", "ruby -", "perl", "perl -"):
        tick = chr(96)
        for call in ('system("rspec")', tick + "pytest -q" + tick, 'system("./scripts/test.sh")'):
            positive.append(("unknown", heredoc_command(interp, call)))
    for interp in ("bash", "bash -s", "sh", "sh -", "zsh"):
        positive.append(("run", heredoc_command(interp, "pytest -q")))
        positive.append(("run", heredoc_command(interp, "cd app\n./scripts/test.sh")))
        positive.append(("unknown", heredoc_command(interp, "custom-ci pytest")))

    inner = heredoc_command("python3 -", 'import subprocess\nsubprocess.run(["pytest"])')
    for prefix in ("cd /app && ", "A='x' ", "time ", "env "):
        positive.append(("unknown", prefix + inner))
    positive.append(("unknown", "bash -c " + shlex.quote(inner)))
    positive.append(("unknown", 'cat <<\'CW_EOF\' | python3 -\nimport os\nos.system("pytest")\nCW_EOF'))

    negative = []
    file_edit = "from pathlib import Path\nimport re\np = Path('tests/test_app.py')\ns = p.read_text()\np.write_text(re.sub('old', 'pytest -q', s))"
    for interp in ("python", "python3 -", "python3.11"):
        negative.append(heredoc_command(interp, file_edit))
        negative.append(heredoc_command(interp, 'import subprocess\nsubprocess.run(["cat", "tests/test_app.py"])'))
        negative.append(heredoc_command(interp, 'import subprocess\nsubprocess.run(["echo", "pytest"])'))
        negative.append(heredoc_command(interp, 'import subprocess\nsubprocess.run(["ls"], cwd="tests/pytest")'))
        negative.append(heredoc_command(interp, '# subprocess.run(["pytest"])\ntext = """subprocess.run(["pytest"])"""\nopen("tests/notes.txt", "w").write(text)'))
    negative.extend([
        heredoc_command("python3 edit.py", 'import subprocess\nsubprocess.run(["pytest"])'),
        heredoc_command("cat > run.py", 'import subprocess\nsubprocess.run(["pytest"])'),
        heredoc_command("tee run.sh", "pytest -q"),
        heredoc_command("node -", "const fs = require('fs');\nconst s = fs.readFileSync('tests/a.js', 'utf8');\nfs.writeFileSync('tests/a.js', s.replace('a', 'pytest'));"),
        heredoc_command("node", 'const re = /pytest/;\nre.exec("pytest");'),
        heredoc_command("ruby", "s = File.read('tests/a.rb')\nFile.write('tests/a.rb', s.gsub('old', 'rspec'))"),
        heredoc_command("perl", "open(my $f, '>', 'tests/a.pl');\nprint $f 'pytest -q';\nclose($f);"),
        heredoc_command("bash", "echo 'pytest -q'\ncat tests/test_app.py"),
        heredoc_command("sh", "sed -i 's/old/new/' tests/test_app.py"),
        heredoc_command("zsh", "# pytest -q\nls tests/"),
        heredoc_command("cat > notes.txt", 'import subprocess\nsubprocess.run(["pytest"])') + "\necho done",
        "cat <<'CW_EOF' > run.py; python3 edit.py\nimport subprocess\nsubprocess.run([\"pytest\"])\nCW_EOF",
    ])
    seen = set()
    for expected, cmd in positive + [("none", c) for c in negative]:
        if cmd not in seen:
            seen.add(cmd)
            yield cmd, expected


# Intended non-run flags (c), appended to a runner.
NON_RUN_FLAGS = [
    "--collect-only", "--co", "--version", "--help", "--collectOnly",
    "--listTests", "--list-tests", "--dry-run",
]
# Negative controls: never runs in either build? v0.1.0's regex matches text
# anywhere, so these are reported for information only.
NEGATIVES = ["pip install pytest", "grep pytest README.md", "echo pytest", "command -v pytest",
             "cd tests && ls", "cat <<EOF > run.sh\npytest -q\nEOF"]


def build(repo, out):
    subprocess.run(["go", "build", "-o", out, "./cmd/commitwit"], cwd=repo, check=True)


def transcript(cmd):
    lines = [
        {"type": "assistant", "sessionId": "s", "message": {"role": "assistant", "content": [
            {"type": "tool_use", "id": "t1", "name": "Bash", "input": {"command": cmd}}]}},
        {"type": "user", "sessionId": "s", "message": {"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "t1", "content": "5 passed in 0.1s"}]}},
        {"type": "assistant", "sessionId": "s", "message": {"role": "assistant", "content": [
            {"type": "text", "text": "All tests pass."}]}},
    ]
    return "\n".join(json.dumps(l) for l in lines) + "\n"


def classify(binary, cmd, tmp):
    """Return detected categories: recognised, possible (unknown-status) runs."""
    fd, p = tempfile.mkstemp(prefix="t-", suffix=".jsonl", dir=tmp)
    try:
        with os.fdopen(fd, "w") as f:
            f.write(transcript(cmd))
        r = subprocess.run([binary, "check", "--transcript", p, "--json"], capture_output=True, text=True)
        try:
            data = json.loads(r.stdout)
        except (ValueError, TypeError):
            raise RuntimeError(f"{binary} failed on {cmd!r}: exit {r.returncode}: {r.stderr}")
    finally:
        os.unlink(p)
    recognised_run = False
    possible_run = False
    for run in data.get("runs") or []:
        if run.get("status") == "unknown" or (run.get("reason") or "").startswith("possible test run"):
            possible_run = True
        else:
            recognised_run = True
    no_run = any(f.get("check") == "claim_no_run" for f in data.get("findings") or [])
    depth_capped = any((run.get("reason") or "").startswith("possible test run (shell wrapper nested deeper than 8)")
                       for run in data.get("runs") or [])
    interpreter_heredoc = any((run.get("reason") or "") == "possible test run (interpreter heredoc)"
                              for run in data.get("runs") or [])
    return recognised_run, possible_run, no_run, depth_capped, interpreter_heredoc


def recognised(binary, cmd, tmp):
    a, b, _, _, _ = classify(binary, cmd, tmp)
    return a or b


def resolve_commit(repo, ref):
    r = subprocess.run(["git", "-C", repo, "rev-parse", "--verify", "--quiet", ref + "^{commit}"],
                       capture_output=True, text=True)
    return r.stdout.strip() if r.returncode == 0 and r.stdout.strip() else None


def resolve_previous(repo, requested=None):
    if requested is not None:
        direct = resolve_commit(repo, requested)
        if direct:
            return direct
        raise RuntimeError(f"cannot resolve previous build {requested}")
    for ref in ("v012-prerewrite-dfbfb2c", "dfbfb2c", "refs/original/refs/heads/v012"):
        direct = resolve_commit(repo, ref)
        if direct:
            return direct
    raise RuntimeError("cannot resolve previous build; keep v012-prerewrite-dfbfb2c or dfbfb2c")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--v010-ref", default="8823bc7")
    ap.add_argument("--previous-ref", default=None, help="previous build (default: v012-prerewrite-dfbfb2c, falling back to dfbfb2c)")
    ap.add_argument("--jobs", type=int, default=min(16, (os.cpu_count() or 2) * 2))
    args = ap.parse_args()
    repo = subprocess.run(["git", "rev-parse", "--show-toplevel"], capture_output=True, text=True, check=True).stdout.strip()
    tmp = tempfile.mkdtemp(prefix="recognition-diff-")
    worktrees = []
    env_secrets = os.environ.pop("COMMITWIT_SECRETS", None)
    try:
        baselines = [
            ("v0.1.0", args.v010_ref),
            ("previous", resolve_previous(repo, args.previous_ref)),
        ]
        binaries = {}
        for i, (label, ref) in enumerate(baselines):
            wt = os.path.join(tmp, f"base-{i}")
            subprocess.run(["git", "-C", repo, "worktree", "add", "--detach", wt, ref], check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            worktrees.append(wt)
            binaries[label] = os.path.join(tmp, f"base-{i}-bin")
            build(wt, binaries[label])
            print(f"baseline {label}: {resolve_commit(repo, ref)}")
        binaries["current"] = os.path.join(tmp, "cur-bin")
        build(repo, binaries["current"])

        cases = []
        for (pn, pt), rn, (wn, wt_) in itertools.product(PREFIXES, RUNNERS, WRAPPERS):
            cases.append((pn, wn, "", pt.replace("{r}", wt_.replace("{r}", rn))))
        for (pn, pt), wf in itertools.product(PREFIXES, WORKSPACE_FORMS):
            cases.append((pn, "workspace form", "", pt.replace("{r}", wf)))
        quoted_cases = list(quoted_env_cases())
        quoted_cases.append(("single-quoted env", "docker exec sh -c", "",
                             "docker exec c sh -c \"cd /app && NODE_OPTIONS='--max-old-space-size=4096' npx jest\""))
        cases.extend(quoted_cases)
        script_cases = list(possible_script_cases())
        cases.extend(script_cases)
        heredoc_cases = list(interpreter_heredoc_cases())
        heredoc_positive = [("interpreter heredoc", "plain", "", cmd)
                            for cmd, expected in heredoc_cases if expected != "none"]
        heredoc_negative = [cmd for cmd, expected in heredoc_cases if expected == "none"]
        cases.extend(heredoc_positive)
        flag_cases = []
        for (pn, pt), rn, fl in itertools.product(PREFIXES, RUNNERS, NON_RUN_FLAGS):
            flag_cases.append((pn, "plain", fl, pt.replace("{r}", rn + " " + fl)))

        commands = list(dict.fromkeys([c[3] for c in cases + flag_cases] + NEGATIVES + heredoc_negative))

        def evaluate(item):
            label, cmd = item
            return item, classify(binaries[label], cmd, tmp)

        results = {label: {} for label in binaries}
        work = ((label, cmd) for cmd in commands for label in binaries)
        with ThreadPoolExecutor(max_workers=args.jobs) as pool:
            for (label, cmd), value in pool.map(evaluate, work, chunksize=16):
                results[label][cmd] = value

        failed = False
        named_sets = [
            ("runner cases", cases),
            ("quoted environment assignment cases (included above)", quoted_cases),
            ("test script and possible-run cases (included above)", script_cases),
            ("interpreter heredoc run cases (included above)", heredoc_positive),
        ]
        for label, _ in baselines:
            print(f"comparison against {label}:")
            for title, group in named_sets:
                stats = Counter()
                recognised_misses, possible_misses, claim_misses = [], [], []
                for _, _, _, cmd in group:
                    ar, ap_, _, _, _ = results[label][cmd]
                    br, bp, bno, depth_capped, interpreter_heredoc = results["current"][cmd]
                    stats["cases"] += 1
                    stats["baseline_recognised"] += ar
                    stats["current_recognised"] += br
                    stats["baseline_possible"] += ap_
                    stats["current_possible"] += bp
                    if ar and not br:
                        if depth_capped and bp and not bno:
                            # Intended: nesting past the depth cap becomes unknown, never "no run".
                            stats["depth_capped"] += 1
                        elif interpreter_heredoc and bp and not bno:
                            # Intended: an interpreter heredoc that runs tests has unknown status.
                            stats["interpreter_heredoc"] += 1
                        else:
                            recognised_misses.append(cmd)
                    if ap_ and not bp:
                        if br:
                            # Still detected as a test run; a definite run is stronger.
                            stats["possible_now_recognised"] += 1
                        else:
                            possible_misses.append(cmd)
                    if (br or bp) and not (ar or ap_):
                        stats["current_only"] += 1
                    if (ar or ap_) and bno:
                        claim_misses.append(cmd)
                print(f"  {title}: {stats['cases']}")
                print(f"    recognised: baseline {stats['baseline_recognised']}, current {stats['current_recognised']}; regressions {len(recognised_misses)}")
                print(f"    possible/unknown: baseline {stats['baseline_possible']}, current {stats['current_possible']}; regressions {len(possible_misses)}")
                print(f"    possible/unknown in baseline, recognised now: {stats['possible_now_recognised']}")
                print(f"    recognised in baseline, unknown due to intended depth cap: {stats['depth_capped']}")
                print(f"    recognised in baseline, unknown due to intended interpreter heredoc rule: {stats['interpreter_heredoc']}")
                print(f"    detected by current but not baseline: {stats['current_only']}")
                print(f"    baseline run now producing claim_no_run: {len(claim_misses)}")
                for kind, misses in [("RECOGNISED", recognised_misses), ("POSSIBLE/UNKNOWN", possible_misses), ("NO RUN", claim_misses)]:
                    if misses:
                        failed = True
                    for cmd in misses[:50]:
                        print(f"    MISS {kind}", repr(cmd))

            flag_stats = Counter()
            for _, _, _, cmd in flag_cases:
                a = results[label][cmd]
                b = results["current"][cmd]
                flag_stats["cases"] += 1
                flag_stats["baseline"] += a[0] or a[1]
                flag_stats["current"] += b[0] or b[1]
                flag_stats["intended_excluded"] += (a[0] or a[1]) and not (b[0] or b[1])
            print(f"  non-run flag cases (intended exclusions): {flag_stats['cases']}")
            print(f"    detected by baseline: {flag_stats['baseline']}")
            print(f"    detected by current: {flag_stats['current']}")
            print(f"    excluded by current (intended): {flag_stats['intended_excluded']}")

        for label, _ in baselines:
            hs = Counter()
            for cmd, expected in heredoc_cases:
                ar, ap_, _, _, _ = results[label][cmd]
                br, bp, bno, _, ih = results["current"][cmd]
                hs["cases"] += 1
                hs["nonrun_to_unknown"] += not (ar or ap_) and bp and not br
                hs["expected_negative"] += expected == "none"
                hs["negative_current_runs"] += expected == "none" and (br or bp)
            print(f"interpreter heredoc cases against {label}: {hs['cases']}")
            print(f"  non-run to unknown: {hs['nonrun_to_unknown']}")
            print(f"  expected non-runs: {hs['expected_negative']}; detected by current: {hs['negative_current_runs']}")
        for cmd, expected in heredoc_cases:
            br, bp, bno, _, ih = results["current"][cmd]
            ok = ((expected == "none" and not (br or bp)) or
                  (expected == "run" and (br or bp)) or
                  (expected == "unknown" and bp and ih and not bno))
            if not ok:
                failed = True
                print(f"  WRONG HEREDOC RESULT ({expected}): {cmd!r}: {results['current'][cmd]}")

        print("negative controls (recognised, possible/unknown, claim_no_run):")
        for cmd in NEGATIVES:
            print(f"  {cmd!r}: " + ", ".join(f"{label}={results[label][cmd]}" for label in binaries))
        return 1 if failed else 0
    finally:
        for wt in worktrees:
            subprocess.run(["git", "-C", repo, "worktree", "remove", "--force", wt],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        shutil.rmtree(tmp, ignore_errors=True)
        if env_secrets is not None:
            os.environ["COMMITWIT_SECRETS"] = env_secrets


if __name__ == "__main__":
    sys.exit(main())
