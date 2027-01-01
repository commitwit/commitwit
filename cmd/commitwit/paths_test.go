package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/commitwit/commitwit/internal/card"
	"github.com/commitwit/commitwit/internal/check"
)

var pathClasses = []string{".env*", "*.pem", "*.key", "id_rsa*", "*.p12", "credentials*", "~/.aws/credentials", "~/.ssh/*", "*.tfvars"}

func fixturePaths(t *testing.T, fixture string) []string {
	t.Helper()
	b, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatal(err)
	}
	set := map[string]bool{}
	var paths []string
	add := func(p string) {
		if p != "" && !set[p] {
			set[p] = true
			paths = append(paths, p)
		}
	}
	for _, l := range strings.Split(string(b), "\n") {
		if strings.TrimSpace(l) == "" {
			continue
		}
		var d struct {
			Message struct {
				Content json.RawMessage `json:"content"`
			} `json:"message"`
		}
		if err := json.Unmarshal([]byte(l), &d); err != nil {
			t.Fatal(err)
		}
		var blocks []struct {
			Type  string         `json:"type"`
			Input map[string]any `json:"input"`
		}
		if json.Unmarshal(d.Message.Content, &blocks) != nil {
			continue
		}
		for _, bl := range blocks {
			for _, k := range []string{"file_path", "path"} {
				if p, ok := bl.Input[k].(string); ok {
					add(p)
				}
			}
			if cmd, ok := bl.Input["command"].(string); ok {
				for _, tok := range strings.Fields(cmd) {
					tok = strings.Trim(tok, "\"'")
					if check.SecretPathKind(tok) != "" {
						add(tok)
					}
				}
			}
		}
	}
	return paths
}

func TestNoFixturePathsInPostedOutput(t *testing.T) {
	fixtures, err := filepath.Glob(filepath.Join("..", "..", "testdata", "secrets", "*.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	old, err := filepath.Glob(filepath.Join("..", "..", "testdata", "*.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	fixtures = append(fixtures, old...)
	tmp := t.TempDir()
	key := filepath.Join(tmp, "key")
	sha := "ad16cef14bb323fd7bc3a4e5d01d9bc94dcb502c"
	checked := 0
	for _, fixture := range fixtures {
		t.Run(filepath.Base(fixture), func(t *testing.T) {
			paths := fixturePaths(t, fixture)
			receiptOut, errOut, code := capture(t, []string{"receipt", "--transcript", fixture, "--sha", sha, "--key", key, "--secrets"})
			if code != 0 {
				t.Fatalf("receipt exit %d: %s", code, errOut)
			}
			cardOut, errOut, code := capture(t, []string{"card", "--transcript", fixture, "--sha", sha, "--key", key, "--secrets"})
			if code != 0 {
				t.Fatalf("card exit %d: %s", code, errOut)
			}
			embedded, found, err := card.ExtractReceipt(cardOut)
			if err != nil || !found {
				t.Fatalf("card receipt: found=%v err=%v", found, err)
			}
			outputs := map[string]string{
				"receipt":       receiptOut,
				"card":          cardOut,
				"embedded card": string(embedded),
			}
			if strings.Contains(fixture, string(filepath.Separator)+"secrets"+string(filepath.Separator)) {
				jsonOut, _, c1 := capture(t, []string{"check", "--transcript", fixture, "--json", "--secrets"})
				plainOut, _, c2 := capture(t, []string{"check", "--transcript", fixture, "--secrets"})
				if c1 > 1 || c2 > 1 {
					t.Fatalf("check exit codes %d, %d", c1, c2)
				}
				outputs["check --json"] = jsonOut
				outputs["check"] = plainOut
			}
			for name, out := range outputs {
				// Pattern classes are allowed and may contain a short file name,
				// such as .env inside .env*.
				for _, c := range []string{"~/.aws/credentials", ".env*", "*.pem", "*.key", "id_rsa*", "*.p12", "credentials*", "~/.ssh/*", "*.tfvars"} {
					out = strings.ReplaceAll(out, c, "")
				}
				for _, p := range paths {
					// Match the whole path, not part of a longer fixed word.
					re := regexp.MustCompile(`(?:^|[^A-Za-z0-9_./~-])` + regexp.QuoteMeta(p) + `(?:$|[^A-Za-z0-9_./~-])`)
					if re.MatchString(out) {
						t.Errorf("%s output contains fixture path %q", name, p)
					}
				}
			}
			checked += len(paths)
		})
	}
	if checked < 10 {
		t.Fatalf("only %d fixture paths checked", checked)
	}
}

func TestCheckShowPaths(t *testing.T) {
	fixture := filepath.Join("..", "..", "testdata", "secrets", "all_types.jsonl")
	type report struct {
		SecretFindings []check.SecretFinding `json:"secret_findings"`
		SecretNotes    []check.SecretNote    `json:"secret_notes"`
	}
	read := func(args ...string) report {
		t.Helper()
		out, errOut, code := capture(t, append([]string{"check", "--transcript", fixture, "--secrets"}, args...))
		if code != 1 {
			t.Fatalf("exit %d: %s", code, errOut)
		}
		var r report
		if err := json.Unmarshal([]byte(out), &r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	want := map[string]string{
		".env":                  ".env*",
		"config/server.pem":     "*.pem",
		"~/.aws/credentials":    "~/.aws/credentials",
		"/home/dev/.ssh/id_rsa": "id_rsa*",
		"infra/prod.tfvars":     "*.tfvars",
	}
	hash := func(p string) string {
		h := sha256.Sum256([]byte(p))
		return hex.EncodeToString(h[:])
	}
	byHash := map[string]string{}
	for p := range want {
		byHash[hash(p)] = p
	}
	n := 0
	for _, f := range append(notesAsRecords(read("--json").SecretNotes), read("--json").SecretFindings...) {
		if f.Location.Path != "" {
			t.Errorf("default JSON shows path %q", f.Location.Path)
		}
		if f.Rule == "a" {
			n++
			p, ok := byHash[f.Location.PathHash]
			if !ok || f.Location.PathClass != want[p] {
				t.Errorf("unexpected default location: %+v", f.Location)
			}
		}
	}
	if n != len(want) {
		t.Errorf("got %d rule (a) notes, want %d", n, len(want))
	}
	for _, f := range append(notesAsRecords(read("--json", "--show-paths").SecretNotes), read("--json", "--show-paths").SecretFindings...) {
		if f.Rule == "a" && f.Location.Path != byHash[f.Location.PathHash] {
			t.Errorf("--show-paths JSON location: %+v", f.Location)
		}
		if f.Rule != "a" && f.Location.Path != "" {
			t.Errorf("--show-paths should only add rule (a) paths: %+v", f)
		}
	}
	plain, _, _ := capture(t, []string{"check", "--transcript", fixture, "--secrets", "--show-paths"})
	for p := range want {
		if !strings.Contains(plain, "path "+p) {
			t.Errorf("--show-paths plain output missing %q:\n%s", p, plain)
		}
	}

	tmp := t.TempDir()
	sha := "ad16cef14bb323fd7bc3a4e5d01d9bc94dcb502c"
	cardOut, errOut, code := capture(t, []string{"card", "--transcript", fixture, "--sha", sha, "--key", filepath.Join(tmp, "key"), "--secrets"})
	if code != 0 {
		t.Fatalf("card exit %d: %s", code, errOut)
	}
	bt := string(rune(96))
	for p, class := range want {
		loc := fmt.Sprintf("%s%s%s path sha256 %s%s%s", bt, class, bt, bt, hash(p)[:12], bt)
		if !strings.Contains(cardOut, loc) {
			t.Errorf("card missing location %q", loc)
		}
	}
	for _, cmd := range []string{"card", "receipt"} {
		_, _, code := capture(t, []string{cmd, "--transcript", fixture, "--sha", sha, "--key", filepath.Join(tmp, "key"), "--show-paths"})
		if code == 0 {
			t.Errorf("%s accepted --show-paths", cmd)
		}
	}

	// Even a directly constructed finding with a clear path is not rendered.
	md := card.RenderWithSecrets(check.Report{}, []check.SecretFinding{{
		Check: "secret_exposure", Rule: "a", SecretType: "pem_file",
		Location: check.SecretLocation{Tool: "Read", Path: "private-dir/server.pem", PathClass: "*.pem", PathHash: hash("private-dir/server.pem")},
	}}, nil)
	if strings.Contains(md, "private-dir/server.pem") {
		t.Errorf("card rendered a clear path:\n%s", md)
	}
}

func notesAsRecords(notes []check.SecretNote) []check.SecretFinding {
	out := make([]check.SecretFinding, 0, len(notes))
	for _, n := range notes {
		out = append(out, check.SecretFinding{Check: n.Check, Rule: n.Rule, SecretType: n.SecretType, Location: n.Location})
	}
	return out
}

func TestSecretPathClasses(t *testing.T) {
	cases := map[string]string{
		".env.local":                 ".env*",
		"a/server.pem":               "*.pem",
		"a/server.key":               "*.key",
		"id_rsa":                     "id_rsa*",
		"client.p12":                 "*.p12",
		"creds/credentials.json":     "credentials*",
		"/home/dev/.aws/credentials": "~/.aws/credentials",
		"~/.ssh/config":              "~/.ssh/*",
		"prod.tfvars":                "*.tfvars",
		".env.example":               "",
	}
	seen := map[string]bool{}
	for p, want := range cases {
		if got := check.SecretPathClass(p); got != want {
			t.Errorf("SecretPathClass(%q) = %q, want %q", p, got, want)
		}
		seen[want] = true
	}
	for _, c := range pathClasses {
		if !seen[c] {
			t.Errorf("no case for %s", c)
		}
	}
}
