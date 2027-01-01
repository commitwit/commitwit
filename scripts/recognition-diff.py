#!/usr/bin/env python3
"""Differential run-recognition harness: v0.1.0 (8823bc7) vs the current build.

Generates synthetic command strings (prefix/chaining forms x runners x wrappers),
runs `check --json` with both binaries on a one-command synthetic transcript, and
asserts that every command v0.1.0 recognises as a test run is also recognised by
the current build, except commands carrying an intended non-run flag (c).

Usage: scripts/recognition-diff.py [--v010-ref 8823bc7]
Uses only synthetic transcripts written to a temporary directory.
"""
import argparse, itertools, json, os, shlex, subprocess, sys, tempfile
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
    ]
    return "\n".join(json.dumps(l) for l in lines) + "\n"


def recognised(binary, cmd, tmp):
    p = os.path.join(tmp, "t.jsonl")
    with open(p, "w") as f:
        f.write(transcript(cmd))
    r = subprocess.run([binary, "check", "--transcript", p, "--json"], capture_output=True, text=True)
    return len(json.loads(r.stdout).get("runs") or []) > 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--v010-ref", default="8823bc7")
    args = ap.parse_args()
    repo = subprocess.run(["git", "rev-parse", "--show-toplevel"], capture_output=True, text=True, check=True).stdout.strip()
    tmp = tempfile.mkdtemp(prefix="recognition-diff-")
    wt = os.path.join(tmp, "v010")
    subprocess.run(["git", "-C", repo, "worktree", "add", "--detach", wt, args.v010_ref], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        b010, bcur = os.path.join(tmp, "v010-bin"), os.path.join(tmp, "cur-bin")
        build(wt, b010)
        build(repo, bcur)

        cases = []
        for (pn, pt), rn, (wn, wt_) in itertools.product(PREFIXES, RUNNERS, WRAPPERS):
            cases.append((pn, wn, "", pt.replace("{r}", wt_.replace("{r}", rn))))
        for (pn, pt), wf in itertools.product(PREFIXES, WORKSPACE_FORMS):
            cases.append((pn, "workspace form", "", pt.replace("{r}", wf)))
        quoted_cases = list(quoted_env_cases())
        quoted_cases.append(("single-quoted env", "docker exec sh -c", "",
                             "docker exec c sh -c \"cd /app && NODE_OPTIONS='--max-old-space-size=4096' npx jest\""))
        cases.extend(quoted_cases)
        flag_cases = []
        for (pn, pt), rn, fl in itertools.product(PREFIXES, RUNNERS, NON_RUN_FLAGS):
            flag_cases.append((pn, "plain", fl, pt.replace("{r}", rn + " " + fl)))

        stats = Counter()
        quoted_stats = Counter()
        regressions = []
        by_prefix = Counter()
        quoted_names = {name for name, _ in QUOTED_ASSIGNMENTS}
        for pn, wn, fl, cmd in cases:
            a, b = recognised(b010, cmd, tmp), recognised(bcur, cmd, tmp)
            if pn in quoted_names:
                quoted_stats["cases"] += 1
                quoted_stats["v010_recognised"] += a
                quoted_stats["current_recognised"] += b
                quoted_stats["regressions"] += a and not b
            stats["cases"] += 1
            stats["v010_recognised"] += a
            stats["current_recognised"] += b
            if a and not b:
                regressions.append(cmd)
                by_prefix[pn] += 1
            if b and not a:
                stats["current_only"] += 1
        flag_stats = Counter()
        for pn, wn, fl, cmd in flag_cases:
            a, b = recognised(b010, cmd, tmp), recognised(bcur, cmd, tmp)
            flag_stats["cases"] += 1
            flag_stats["v010_recognised"] += a
            flag_stats["current_recognised"] += b
            if a and not b:
                flag_stats["intended_excluded"] += 1
        neg = [(c, recognised(b010, c, tmp), recognised(bcur, c, tmp)) for c in NEGATIVES]

        print(f"runner cases: {stats['cases']}")
        print(f"  recognised by v0.1.0: {stats['v010_recognised']}")
        print(f"  recognised by current: {stats['current_recognised']}")
        print(f"  recognised by current but not v0.1.0: {stats['current_only']}")
        print(f"  REGRESSIONS (v0.1.0 yes, current no): {len(regressions)}")
        for pn, n in by_prefix.most_common():
            print(f"    {pn}: {n}")
        for c in regressions[:50]:
            print("    MISS", repr(c))
        print(f"quoted environment assignment cases (included above): {quoted_stats['cases']}")
        print(f"  recognised by v0.1.0: {quoted_stats['v010_recognised']}")
        print(f"  recognised by current: {quoted_stats['current_recognised']}")
        print(f"  regressions: {quoted_stats['regressions']}")
        print(f"non-run flag cases (intended exclusions): {flag_stats['cases']}")
        print(f"  recognised by v0.1.0: {flag_stats['v010_recognised']}")
        print(f"  recognised by current: {flag_stats['current_recognised']}")
        print(f"  excluded by current (intended): {flag_stats['intended_excluded']}")
        print("negative controls (v0.1.0, current):")
        for c, a, b in neg:
            print(f"  {c!r}: {a}, {b}")
        return 1 if regressions else 0
    finally:
        subprocess.run(["git", "-C", repo, "worktree", "remove", "--force", wt],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


if __name__ == "__main__":
    sys.exit(main())
