package check

import (
	"strings"
	"testing"
)

func heredocReport(cmd string) Report {
	evs := bashPair(0, "t1", cmd, "5 passed in 0.1s")
	evs = append(evs, Event{Index: 2, Kind: "assistant_text", Text: "All tests pass."})
	return Analyze(evs, "s", nil)
}

func TestPythonHeredocSubprocessIsUnknown(t *testing.T) {
	rep := heredocReport("python3 - <<'CW_EOF'\nimport subprocess\nsubprocess.run([\"pytest\"])\nCW_EOF")
	if len(rep.Runs) != 1 || rep.Runs[0].Status != Unknown || rep.Runs[0].Reason != interpreterHeredocReason {
		t.Fatalf("runs=%+v, want unknown interpreter heredoc run", rep.Runs)
	}
	if len(rep.Findings) != 0 || len(rep.Notes) != 1 || rep.Notes[0].Check != "claim_unknown" {
		t.Fatalf("findings=%+v notes=%+v, want unknown note", rep.Findings, rep.Notes)
	}
	if !strings.Contains(strings.Join(rep.Notes[0].Basis, ","), "interpreter_heredoc") {
		t.Errorf("basis=%v, want interpreter_heredoc", rep.Notes[0].Basis)
	}
}

func TestPythonHeredocFileEditIsNotRun(t *testing.T) {
	rep := heredocReport("python3 <<'CW_EOF'\nfrom pathlib import Path\nimport re\np = Path('tests/test_app.py')\ns = p.read_text()\np.write_text(re.sub('old', 'new', s))\nCW_EOF")
	if len(rep.Runs) != 0 {
		t.Errorf("runs=%+v, want no run", rep.Runs)
	}
}

func TestBashHeredocRunnerIsRun(t *testing.T) {
	rep := heredocReport("bash <<'CW_EOF'\npytest -q\nCW_EOF")
	if len(rep.Runs) != 1 || rep.Runs[0].Status != Pass {
		t.Errorf("runs=%+v, want one passing run", rep.Runs)
	}
}

func TestInterpreterHeredocCases(t *testing.T) {
	cases := []struct {
		cmd      string
		expected string
	}{
		{"python <<'CW_EOF'\nimport subprocess\nsubprocess.run([\"pytest\", \"-q\"])\nCW_EOF", "unknown"},
		{"python <<'CW_EOF'\nimport subprocess\nsubprocess.call([\"pytest\", \"-q\"])\nCW_EOF", "unknown"},
		{"python <<'CW_EOF'\nimport subprocess\nsubprocess.check_call([\"pytest\", \"-q\"])\nCW_EOF", "unknown"},
		{"python <<'CW_EOF'\nimport subprocess\nsubprocess.check_output([\"pytest\", \"-q\"])\nCW_EOF", "unknown"},
		{"python <<'CW_EOF'\nimport subprocess\nsubprocess.Popen([\"pytest\", \"-q\"])\nCW_EOF", "unknown"},
		{"python <<'CW_EOF'\nimport os, subprocess, sys\nos.system(\"pytest -q\")\nCW_EOF", "unknown"},
		{"python <<'CW_EOF'\nimport os, subprocess, sys\nos.popen(\"go test ./...\").read()\nCW_EOF", "unknown"},
		{"python <<'CW_EOF'\nimport os, subprocess, sys\nsubprocess.run([\"./scripts/test.sh\"])\nCW_EOF", "unknown"},
		{"python <<'CW_EOF'\nimport os, subprocess, sys\nsubprocess.run([sys.executable, \"-m\", \"pytest\"])\nCW_EOF", "unknown"},
		{"python <<'CW_EOF'\nimport os, subprocess, sys\nsubprocess.run(\n    [\"npm\", \"test\"],\n    check=True,\n)\nCW_EOF", "unknown"},
		{"python - <<'CW_EOF'\nimport subprocess\nsubprocess.run([\"pytest\", \"-q\"])\nCW_EOF", "unknown"},
		{"python - <<'CW_EOF'\nimport subprocess\nsubprocess.call([\"pytest\", \"-q\"])\nCW_EOF", "unknown"},
		{"python - <<'CW_EOF'\nimport subprocess\nsubprocess.check_call([\"pytest\", \"-q\"])\nCW_EOF", "unknown"},
		{"python - <<'CW_EOF'\nimport subprocess\nsubprocess.check_output([\"pytest\", \"-q\"])\nCW_EOF", "unknown"},
		{"python - <<'CW_EOF'\nimport subprocess\nsubprocess.Popen([\"pytest\", \"-q\"])\nCW_EOF", "unknown"},
		{"python - <<'CW_EOF'\nimport os, subprocess, sys\nos.system(\"pytest -q\")\nCW_EOF", "unknown"},
		{"python - <<'CW_EOF'\nimport os, subprocess, sys\nos.popen(\"go test ./...\").read()\nCW_EOF", "unknown"},
		{"python - <<'CW_EOF'\nimport os, subprocess, sys\nsubprocess.run([\"./scripts/test.sh\"])\nCW_EOF", "unknown"},
		{"python - <<'CW_EOF'\nimport os, subprocess, sys\nsubprocess.run([sys.executable, \"-m\", \"pytest\"])\nCW_EOF", "unknown"},
		{"python - <<'CW_EOF'\nimport os, subprocess, sys\nsubprocess.run(\n    [\"npm\", \"test\"],\n    check=True,\n)\nCW_EOF", "unknown"},
		{"python3 <<'CW_EOF'\nimport subprocess\nsubprocess.run([\"pytest\", \"-q\"])\nCW_EOF", "unknown"},
		{"python3 <<'CW_EOF'\nimport subprocess\nsubprocess.call([\"pytest\", \"-q\"])\nCW_EOF", "unknown"},
		{"python3 <<'CW_EOF'\nimport subprocess\nsubprocess.check_call([\"pytest\", \"-q\"])\nCW_EOF", "unknown"},
		{"python3 <<'CW_EOF'\nimport subprocess\nsubprocess.check_output([\"pytest\", \"-q\"])\nCW_EOF", "unknown"},
		{"python3 <<'CW_EOF'\nimport subprocess\nsubprocess.Popen([\"pytest\", \"-q\"])\nCW_EOF", "unknown"},
		{"python3 <<'CW_EOF'\nimport os, subprocess, sys\nos.system(\"pytest -q\")\nCW_EOF", "unknown"},
		{"python3 <<'CW_EOF'\nimport os, subprocess, sys\nos.popen(\"go test ./...\").read()\nCW_EOF", "unknown"},
		{"python3 <<'CW_EOF'\nimport os, subprocess, sys\nsubprocess.run([\"./scripts/test.sh\"])\nCW_EOF", "unknown"},
		{"python3 <<'CW_EOF'\nimport os, subprocess, sys\nsubprocess.run([sys.executable, \"-m\", \"pytest\"])\nCW_EOF", "unknown"},
		{"python3 <<'CW_EOF'\nimport os, subprocess, sys\nsubprocess.run(\n    [\"npm\", \"test\"],\n    check=True,\n)\nCW_EOF", "unknown"},
		{"python3 - <<'CW_EOF'\nimport subprocess\nsubprocess.run([\"pytest\", \"-q\"])\nCW_EOF", "unknown"},
		{"python3 - <<'CW_EOF'\nimport subprocess\nsubprocess.call([\"pytest\", \"-q\"])\nCW_EOF", "unknown"},
		{"python3 - <<'CW_EOF'\nimport subprocess\nsubprocess.check_call([\"pytest\", \"-q\"])\nCW_EOF", "unknown"},
		{"python3 - <<'CW_EOF'\nimport subprocess\nsubprocess.check_output([\"pytest\", \"-q\"])\nCW_EOF", "unknown"},
		{"python3 - <<'CW_EOF'\nimport subprocess\nsubprocess.Popen([\"pytest\", \"-q\"])\nCW_EOF", "unknown"},
		{"python3 - <<'CW_EOF'\nimport os, subprocess, sys\nos.system(\"pytest -q\")\nCW_EOF", "unknown"},
		{"python3 - <<'CW_EOF'\nimport os, subprocess, sys\nos.popen(\"go test ./...\").read()\nCW_EOF", "unknown"},
		{"python3 - <<'CW_EOF'\nimport os, subprocess, sys\nsubprocess.run([\"./scripts/test.sh\"])\nCW_EOF", "unknown"},
		{"python3 - <<'CW_EOF'\nimport os, subprocess, sys\nsubprocess.run([sys.executable, \"-m\", \"pytest\"])\nCW_EOF", "unknown"},
		{"python3 - <<'CW_EOF'\nimport os, subprocess, sys\nsubprocess.run(\n    [\"npm\", \"test\"],\n    check=True,\n)\nCW_EOF", "unknown"},
		{"python3.11 - <<'CW_EOF'\nimport subprocess\nsubprocess.run([\"pytest\", \"-q\"])\nCW_EOF", "unknown"},
		{"python3.11 - <<'CW_EOF'\nimport subprocess\nsubprocess.call([\"pytest\", \"-q\"])\nCW_EOF", "unknown"},
		{"python3.11 - <<'CW_EOF'\nimport subprocess\nsubprocess.check_call([\"pytest\", \"-q\"])\nCW_EOF", "unknown"},
		{"python3.11 - <<'CW_EOF'\nimport subprocess\nsubprocess.check_output([\"pytest\", \"-q\"])\nCW_EOF", "unknown"},
		{"python3.11 - <<'CW_EOF'\nimport subprocess\nsubprocess.Popen([\"pytest\", \"-q\"])\nCW_EOF", "unknown"},
		{"python3.11 - <<'CW_EOF'\nimport os, subprocess, sys\nos.system(\"pytest -q\")\nCW_EOF", "unknown"},
		{"python3.11 - <<'CW_EOF'\nimport os, subprocess, sys\nos.popen(\"go test ./...\").read()\nCW_EOF", "unknown"},
		{"python3.11 - <<'CW_EOF'\nimport os, subprocess, sys\nsubprocess.run([\"./scripts/test.sh\"])\nCW_EOF", "unknown"},
		{"python3.11 - <<'CW_EOF'\nimport os, subprocess, sys\nsubprocess.run([sys.executable, \"-m\", \"pytest\"])\nCW_EOF", "unknown"},
		{"python3.11 - <<'CW_EOF'\nimport os, subprocess, sys\nsubprocess.run(\n    [\"npm\", \"test\"],\n    check=True,\n)\nCW_EOF", "unknown"},
		{"python3.12 <<'CW_EOF'\nimport subprocess\nsubprocess.run([\"pytest\", \"-q\"])\nCW_EOF", "unknown"},
		{"python3.12 <<'CW_EOF'\nimport subprocess\nsubprocess.call([\"pytest\", \"-q\"])\nCW_EOF", "unknown"},
		{"python3.12 <<'CW_EOF'\nimport subprocess\nsubprocess.check_call([\"pytest\", \"-q\"])\nCW_EOF", "unknown"},
		{"python3.12 <<'CW_EOF'\nimport subprocess\nsubprocess.check_output([\"pytest\", \"-q\"])\nCW_EOF", "unknown"},
		{"python3.12 <<'CW_EOF'\nimport subprocess\nsubprocess.Popen([\"pytest\", \"-q\"])\nCW_EOF", "unknown"},
		{"python3.12 <<'CW_EOF'\nimport os, subprocess, sys\nos.system(\"pytest -q\")\nCW_EOF", "unknown"},
		{"python3.12 <<'CW_EOF'\nimport os, subprocess, sys\nos.popen(\"go test ./...\").read()\nCW_EOF", "unknown"},
		{"python3.12 <<'CW_EOF'\nimport os, subprocess, sys\nsubprocess.run([\"./scripts/test.sh\"])\nCW_EOF", "unknown"},
		{"python3.12 <<'CW_EOF'\nimport os, subprocess, sys\nsubprocess.run([sys.executable, \"-m\", \"pytest\"])\nCW_EOF", "unknown"},
		{"python3.12 <<'CW_EOF'\nimport os, subprocess, sys\nsubprocess.run(\n    [\"npm\", \"test\"],\n    check=True,\n)\nCW_EOF", "unknown"},
		{"python3 -u - <<'CW_EOF'\nimport subprocess\nsubprocess.run([\"pytest\", \"-q\"])\nCW_EOF", "unknown"},
		{"python3 -u - <<'CW_EOF'\nimport subprocess\nsubprocess.call([\"pytest\", \"-q\"])\nCW_EOF", "unknown"},
		{"python3 -u - <<'CW_EOF'\nimport subprocess\nsubprocess.check_call([\"pytest\", \"-q\"])\nCW_EOF", "unknown"},
		{"python3 -u - <<'CW_EOF'\nimport subprocess\nsubprocess.check_output([\"pytest\", \"-q\"])\nCW_EOF", "unknown"},
		{"python3 -u - <<'CW_EOF'\nimport subprocess\nsubprocess.Popen([\"pytest\", \"-q\"])\nCW_EOF", "unknown"},
		{"python3 -u - <<'CW_EOF'\nimport os, subprocess, sys\nos.system(\"pytest -q\")\nCW_EOF", "unknown"},
		{"python3 -u - <<'CW_EOF'\nimport os, subprocess, sys\nos.popen(\"go test ./...\").read()\nCW_EOF", "unknown"},
		{"python3 -u - <<'CW_EOF'\nimport os, subprocess, sys\nsubprocess.run([\"./scripts/test.sh\"])\nCW_EOF", "unknown"},
		{"python3 -u - <<'CW_EOF'\nimport os, subprocess, sys\nsubprocess.run([sys.executable, \"-m\", \"pytest\"])\nCW_EOF", "unknown"},
		{"python3 -u - <<'CW_EOF'\nimport os, subprocess, sys\nsubprocess.run(\n    [\"npm\", \"test\"],\n    check=True,\n)\nCW_EOF", "unknown"},
		{"node <<'CW_EOF'\nconst child_process = require('child_process');\nrequire(\"child_process\").execSync(\"npm test\")\nCW_EOF", "unknown"},
		{"node <<'CW_EOF'\nconst child_process = require('child_process');\nchild_process.exec(\"pytest -q\")\nCW_EOF", "unknown"},
		{"node <<'CW_EOF'\nconst child_process = require('child_process');\nchild_process.spawn(\"./run_tests.sh\", [])\nCW_EOF", "unknown"},
		{"node - <<'CW_EOF'\nconst child_process = require('child_process');\nrequire(\"child_process\").execSync(\"npm test\")\nCW_EOF", "unknown"},
		{"node - <<'CW_EOF'\nconst child_process = require('child_process');\nchild_process.exec(\"pytest -q\")\nCW_EOF", "unknown"},
		{"node - <<'CW_EOF'\nconst child_process = require('child_process');\nchild_process.spawn(\"./run_tests.sh\", [])\nCW_EOF", "unknown"},
		{"ruby <<'CW_EOF'\nsystem(\"rspec\")\nCW_EOF", "unknown"},
		{"ruby <<'CW_EOF'\n`pytest -q`\nCW_EOF", "unknown"},
		{"ruby <<'CW_EOF'\nsystem(\"./scripts/test.sh\")\nCW_EOF", "unknown"},
		{"ruby - <<'CW_EOF'\nsystem(\"rspec\")\nCW_EOF", "unknown"},
		{"ruby - <<'CW_EOF'\n`pytest -q`\nCW_EOF", "unknown"},
		{"ruby - <<'CW_EOF'\nsystem(\"./scripts/test.sh\")\nCW_EOF", "unknown"},
		{"perl <<'CW_EOF'\nsystem(\"rspec\")\nCW_EOF", "unknown"},
		{"perl <<'CW_EOF'\n`pytest -q`\nCW_EOF", "unknown"},
		{"perl <<'CW_EOF'\nsystem(\"./scripts/test.sh\")\nCW_EOF", "unknown"},
		{"perl - <<'CW_EOF'\nsystem(\"rspec\")\nCW_EOF", "unknown"},
		{"perl - <<'CW_EOF'\n`pytest -q`\nCW_EOF", "unknown"},
		{"perl - <<'CW_EOF'\nsystem(\"./scripts/test.sh\")\nCW_EOF", "unknown"},
		{"bash <<'CW_EOF'\npytest -q\nCW_EOF", "run"},
		{"bash <<'CW_EOF'\ncd app\n./scripts/test.sh\nCW_EOF", "run"},
		{"bash <<'CW_EOF'\ncustom-ci pytest\nCW_EOF", "unknown"},
		{"bash -s <<'CW_EOF'\npytest -q\nCW_EOF", "run"},
		{"bash -s <<'CW_EOF'\ncd app\n./scripts/test.sh\nCW_EOF", "run"},
		{"bash -s <<'CW_EOF'\ncustom-ci pytest\nCW_EOF", "unknown"},
		{"sh <<'CW_EOF'\npytest -q\nCW_EOF", "run"},
		{"sh <<'CW_EOF'\ncd app\n./scripts/test.sh\nCW_EOF", "run"},
		{"sh <<'CW_EOF'\ncustom-ci pytest\nCW_EOF", "unknown"},
		{"sh - <<'CW_EOF'\npytest -q\nCW_EOF", "run"},
		{"sh - <<'CW_EOF'\ncd app\n./scripts/test.sh\nCW_EOF", "run"},
		{"sh - <<'CW_EOF'\ncustom-ci pytest\nCW_EOF", "unknown"},
		{"zsh <<'CW_EOF'\npytest -q\nCW_EOF", "run"},
		{"zsh <<'CW_EOF'\ncd app\n./scripts/test.sh\nCW_EOF", "run"},
		{"zsh <<'CW_EOF'\ncustom-ci pytest\nCW_EOF", "unknown"},
		{"cd /app && python3 - <<'CW_EOF'\nimport subprocess\nsubprocess.run([\"pytest\"])\nCW_EOF", "unknown"},
		{"A='x' python3 - <<'CW_EOF'\nimport subprocess\nsubprocess.run([\"pytest\"])\nCW_EOF", "unknown"},
		{"time python3 - <<'CW_EOF'\nimport subprocess\nsubprocess.run([\"pytest\"])\nCW_EOF", "unknown"},
		{"env python3 - <<'CW_EOF'\nimport subprocess\nsubprocess.run([\"pytest\"])\nCW_EOF", "unknown"},
		{"bash -c 'python3 - <<'\"'\"'CW_EOF'\"'\"'\nimport subprocess\nsubprocess.run([\"pytest\"])\nCW_EOF'", "unknown"},
		{"cat <<'CW_EOF' | python3 -\nimport os\nos.system(\"pytest\")\nCW_EOF", "unknown"},
		{"python <<'CW_EOF'\nfrom pathlib import Path\nimport re\np = Path('tests/test_app.py')\ns = p.read_text()\np.write_text(re.sub('old', 'pytest -q', s))\nCW_EOF", "none"},
		{"python <<'CW_EOF'\nimport subprocess\nsubprocess.run([\"cat\", \"tests/test_app.py\"])\nCW_EOF", "none"},
		{"python <<'CW_EOF'\nimport subprocess\nsubprocess.run([\"echo\", \"pytest\"])\nCW_EOF", "none"},
		{"python <<'CW_EOF'\nimport subprocess\nsubprocess.run([\"ls\"], cwd=\"tests/pytest\")\nCW_EOF", "none"},
		{"python <<'CW_EOF'\n# subprocess.run([\"pytest\"])\ntext = \"\"\"subprocess.run([\"pytest\"])\"\"\"\nopen(\"tests/notes.txt\", \"w\").write(text)\nCW_EOF", "none"},
		{"python3 - <<'CW_EOF'\nfrom pathlib import Path\nimport re\np = Path('tests/test_app.py')\ns = p.read_text()\np.write_text(re.sub('old', 'pytest -q', s))\nCW_EOF", "none"},
		{"python3 - <<'CW_EOF'\nimport subprocess\nsubprocess.run([\"cat\", \"tests/test_app.py\"])\nCW_EOF", "none"},
		{"python3 - <<'CW_EOF'\nimport subprocess\nsubprocess.run([\"echo\", \"pytest\"])\nCW_EOF", "none"},
		{"python3 - <<'CW_EOF'\nimport subprocess\nsubprocess.run([\"ls\"], cwd=\"tests/pytest\")\nCW_EOF", "none"},
		{"python3 - <<'CW_EOF'\n# subprocess.run([\"pytest\"])\ntext = \"\"\"subprocess.run([\"pytest\"])\"\"\"\nopen(\"tests/notes.txt\", \"w\").write(text)\nCW_EOF", "none"},
		{"python3.11 <<'CW_EOF'\nfrom pathlib import Path\nimport re\np = Path('tests/test_app.py')\ns = p.read_text()\np.write_text(re.sub('old', 'pytest -q', s))\nCW_EOF", "none"},
		{"python3.11 <<'CW_EOF'\nimport subprocess\nsubprocess.run([\"cat\", \"tests/test_app.py\"])\nCW_EOF", "none"},
		{"python3.11 <<'CW_EOF'\nimport subprocess\nsubprocess.run([\"echo\", \"pytest\"])\nCW_EOF", "none"},
		{"python3.11 <<'CW_EOF'\nimport subprocess\nsubprocess.run([\"ls\"], cwd=\"tests/pytest\")\nCW_EOF", "none"},
		{"python3.11 <<'CW_EOF'\n# subprocess.run([\"pytest\"])\ntext = \"\"\"subprocess.run([\"pytest\"])\"\"\"\nopen(\"tests/notes.txt\", \"w\").write(text)\nCW_EOF", "none"},
		{"python3 edit.py <<'CW_EOF'\nimport subprocess\nsubprocess.run([\"pytest\"])\nCW_EOF", "none"},
		{"cat > run.py <<'CW_EOF'\nimport subprocess\nsubprocess.run([\"pytest\"])\nCW_EOF", "none"},
		{"tee run.sh <<'CW_EOF'\npytest -q\nCW_EOF", "none"},
		{"node - <<'CW_EOF'\nconst fs = require('fs');\nconst s = fs.readFileSync('tests/a.js', 'utf8');\nfs.writeFileSync('tests/a.js', s.replace('a', 'pytest'));\nCW_EOF", "none"},
		{"node <<'CW_EOF'\nconst re = /pytest/;\nre.exec(\"pytest\");\nCW_EOF", "none"},
		{"ruby <<'CW_EOF'\ns = File.read('tests/a.rb')\nFile.write('tests/a.rb', s.gsub('old', 'rspec'))\nCW_EOF", "none"},
		{"perl <<'CW_EOF'\nopen(my $f, '>', 'tests/a.pl');\nprint $f 'pytest -q';\nclose($f);\nCW_EOF", "none"},
		{"bash <<'CW_EOF'\necho 'pytest -q'\ncat tests/test_app.py\nCW_EOF", "none"},
		{"sh <<'CW_EOF'\nsed -i 's/old/new/' tests/test_app.py\nCW_EOF", "none"},
		{"zsh <<'CW_EOF'\n# pytest -q\nls tests/\nCW_EOF", "none"},
		{"cat > notes.txt <<'CW_EOF'\nimport subprocess\nsubprocess.run([\"pytest\"])\nCW_EOF\necho done", "none"},
		{"cat <<'CW_EOF' > run.py; python3 edit.py\nimport subprocess\nsubprocess.run([\"pytest\"])\nCW_EOF", "none"},
	}
	for _, c := range cases {
		rep := heredocReport(c.cmd)
		switch c.expected {
		case "none":
			if len(rep.Runs) != 0 {
				t.Errorf("%q: runs=%+v, want no run", c.cmd, rep.Runs)
			}
		case "unknown":
			if len(rep.Runs) != 1 || rep.Runs[0].Status != Unknown || rep.Runs[0].Reason != interpreterHeredocReason {
				t.Errorf("%q: runs=%+v, want unknown interpreter heredoc run", c.cmd, rep.Runs)
			}
		case "run":
			if len(rep.Runs) != 1 {
				t.Errorf("%q: runs=%+v, want one run", c.cmd, rep.Runs)
			}
		}
	}
}
