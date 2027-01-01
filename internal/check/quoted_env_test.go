package check

import (
	"reflect"
	"testing"
)

func TestQuotedEnvironmentAssignments(t *testing.T) {
	positives := []string{
		"{ A='x' pytest; }",
		"if true; then A='x' pytest; fi",
		"A='x' python3.11 -m pytest tests -q",
		"docker exec c sh -c \"cd /app && NODE_OPTIONS='--max-old-space-size=4096' npx jest\"",
		"A='x' python3.11 -m pytest -q",
		"cd /app && A='x' python3.11 -m pytest -q",
		"A='x' \\\n  B=\"two words\" \\\n  pytest -q",
		"sh -c \"A='x' python3.11 -m pytest -q\"",
		"bash -c 'A='\\''x'\\'' python3.11 -m pytest -q'",
		"docker exec c sh -c \"cd /app && A='x' python3.11 -m pytest -q\"",
		"A=\"x y\" python3.11 -m pytest -q",
		"cd /app && A=\"x y\" python3.11 -m pytest -q",
		"A=\"x y\" \\\n  B=\"two words\" \\\n  pytest -q",
		"sh -c \"A=\\\"x y\\\" python3.11 -m pytest -q\"",
		"bash -c 'A=\"x y\" python3.11 -m pytest -q'",
		"docker exec c sh -c \"cd /app && A=\\\"x y\\\" python3.11 -m pytest -q\"",
		"A='a b' python3.11 -m pytest -q",
		"cd /app && A='a b' python3.11 -m pytest -q",
		"A='a b' \\\n  B=\"two words\" \\\n  pytest -q",
		"sh -c \"A='a b' python3.11 -m pytest -q\"",
		"bash -c 'A='\\''a b'\\'' python3.11 -m pytest -q'",
		"docker exec c sh -c \"cd /app && A='a b' python3.11 -m pytest -q\"",
		"A=pre\"q\"post python3.11 -m pytest -q",
		"cd /app && A=pre\"q\"post python3.11 -m pytest -q",
		"A=pre\"q\"post \\\n  B=\"two words\" \\\n  pytest -q",
		"sh -c \"A=pre\\\"q\\\"post python3.11 -m pytest -q\"",
		"bash -c 'A=pre\"q\"post python3.11 -m pytest -q'",
		"docker exec c sh -c \"cd /app && A=pre\\\"q\\\"post python3.11 -m pytest -q\"",
		"A=it\\'s python3.11 -m pytest -q",
		"cd /app && A=it\\'s python3.11 -m pytest -q",
		"A=it\\'s \\\n  B=\"two words\" \\\n  pytest -q",
		"sh -c \"A=it\\\\'s python3.11 -m pytest -q\"",
		"bash -c 'A=it\\'\\''s python3.11 -m pytest -q'",
		"docker exec c sh -c \"cd /app && A=it\\\\'s python3.11 -m pytest -q\"",
		"A=\"say \\\"hi\\\"\" python3.11 -m pytest -q",
		"cd /app && A=\"say \\\"hi\\\"\" python3.11 -m pytest -q",
		"A=\"say \\\"hi\\\"\" \\\n  B=\"two words\" \\\n  pytest -q",
		"sh -c \"A=\\\"say \\\\\\\"hi\\\\\\\"\\\" python3.11 -m pytest -q\"",
		"bash -c 'A=\"say \\\"hi\\\"\" python3.11 -m pytest -q'",
		"docker exec c sh -c \"cd /app && A=\\\"say \\\\\\\"hi\\\\\\\"\\\" python3.11 -m pytest -q\"",
		"A='' python3.11 -m pytest -q",
		"cd /app && A='' python3.11 -m pytest -q",
		"A='' \\\n  B=\"two words\" \\\n  pytest -q",
		"sh -c \"A='' python3.11 -m pytest -q\"",
		"bash -c 'A='\\'''\\'' python3.11 -m pytest -q'",
		"docker exec c sh -c \"cd /app && A='' python3.11 -m pytest -q\"",
		"A=\"\" python3.11 -m pytest -q",
		"cd /app && A=\"\" python3.11 -m pytest -q",
		"A=\"\" \\\n  B=\"two words\" \\\n  pytest -q",
		"sh -c \"A=\\\"\\\" python3.11 -m pytest -q\"",
		"bash -c 'A=\"\" python3.11 -m pytest -q'",
		"docker exec c sh -c \"cd /app && A=\\\"\\\" python3.11 -m pytest -q\"",
		"A='a;b && c | d' python3.11 -m pytest -q",
		"cd /app && A='a;b && c | d' python3.11 -m pytest -q",
		"A='a;b && c | d' \\\n  B=\"two words\" \\\n  pytest -q",
		"sh -c \"A='a;b && c | d' python3.11 -m pytest -q\"",
		"bash -c 'A='\\''a;b && c | d'\\'' python3.11 -m pytest -q'",
		"docker exec c sh -c \"cd /app && A='a;b && c | d' python3.11 -m pytest -q\"",
		"A='a>b' python3.11 -m pytest -q",
		"cd /app && A='a>b' python3.11 -m pytest -q",
		"A='a>b' \\\n  B=\"two words\" \\\n  pytest -q",
		"sh -c \"A='a>b' python3.11 -m pytest -q\"",
		"bash -c 'A='\\''a>b'\\'' python3.11 -m pytest -q'",
		"docker exec c sh -c \"cd /app && A='a>b' python3.11 -m pytest -q\"",
		"A=\"line\nbreak\" python3.11 -m pytest -q",
		"cd /app && A=\"line\nbreak\" python3.11 -m pytest -q",
		"A=\"line\nbreak\" \\\n  B=\"two words\" \\\n  pytest -q",
		"sh -c \"A=\\\"line\nbreak\\\" python3.11 -m pytest -q\"",
		"bash -c 'A=\"line\nbreak\" python3.11 -m pytest -q'",
		"docker exec c sh -c \"cd /app && A=\\\"line\nbreak\\\" python3.11 -m pytest -q\"",
	}
	for _, cmd := range positives {
		runs := runStatuses(cmd, "5 passed in 0.1s")
		if len(runs) != 1 || runs[0].Status != Pass {
			t.Errorf("%q: runs=%+v, want one passing run", cmd, runs)
		}
	}
	negatives := []string{
		"A='x y' echo pytest",
		"bash -c \"A='x y' echo pytest\"",
		"A='pytest -q' ls",
		"echo \"A='x' pytest -q\"",
		"A='x' pytest --collect-only",
	}
	for _, cmd := range negatives {
		if runs := runStatuses(cmd, "ok"); len(runs) != 0 {
			t.Errorf("%q: runs=%+v, want no run", cmd, runs)
		}
	}
}

func TestShellQuotingKeepsAssignmentValuesWhole(t *testing.T) {
	toks := tokenizeShell("A=pre\"q r\"'s;t'\\ u B=\"x \\\" y\" pytest>out.txt")
	var got []string
	for _, tk := range toks {
		got = append(got, tk.val)
	}
	want := []string{"A=preq rs;t u", "B=x \" y", "pytest", ">", "out.txt"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("tokens = %q, want %q", got, want)
	}
	if len(toks) < 3 || !toks[0].assignment || !toks[1].assignment || toks[2].assignment {
		t.Errorf("unexpected assignment flags: %+v", toks)
	}
	for _, cmd := range []string{"'A=x' pytest", "A'=x' pytest", "A\\=x pytest"} {
		ts := tokenizeShell(cmd)
		if len(ts) == 0 || ts[0].assignment {
			t.Errorf("%q: quoted name or equals sign treated as an assignment", cmd)
		}
	}
}
