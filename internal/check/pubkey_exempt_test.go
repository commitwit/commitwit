package check

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"strings"
	"testing"

	"github.com/commitwit/commitwit/internal/redact"
)

func realPubPEM(t *testing.T) (ed25519.PublicKey, string) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return pub, string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func bashResult(cmd, out string) []Event {
	return []Event{
		{Index: 0, Kind: "tool_use", ToolID: "b1", ToolName: "Bash", Command: cmd},
		{Index: 1, Kind: "tool_result", ToolID: "b1", Output: out},
	}
}

func TestWellFormedPublicKeyAndMarkerExempt(t *testing.T) {
	pub, pemStr := realPubPEM(t)
	rawB64 := base64.StdEncoding.EncodeToString(pub)
	rec := "{\"algorithm\":\"ed25519\",\"public_key\":\"" + rawB64 + "\",\"signature\":\"sig\"}"
	marker := "<!-- commitwit-receipt:v1 " + base64.StdEncoding.EncodeToString([]byte(rec)) + " -->"

	// Well-formed PEM public key read from key.pub: exempt by content.
	sr := ScanSecrets([]Event{
		{Index: 0, Kind: "tool_use", ToolID: "r1", ToolName: "Read", FilePath: "/Users/me/.commitwit/key.pub"},
		{Index: 1, Kind: "tool_result", ToolID: "r1", Output: pemStr},
	}, redact.New())
	if len(sr.Findings) != 0 {
		t.Errorf("well-formed PEM public key produced findings: %+v", sr.Findings)
	}

	// Well-formed card marker: exempt.
	sr = ScanSecrets(bashResult("cat card.md", marker), redact.New())
	if len(sr.Findings) != 0 {
		t.Errorf("well-formed card marker produced findings: %+v", sr.Findings)
	}

	// Exact bytes of the active public key (raw base64 in receipt JSON): exempt when supplied.
	sr = ScanSecretsExempting(bashResult("commitwit receipt", rec), redact.New(), rawB64)
	if len(sr.Findings) != 0 {
		t.Errorf("active public key produced findings: %+v", sr.Findings)
	}
	_ = strings.TrimSpace
}

func TestPublicKeyExclusionBypassesStillCaught(t *testing.T) {
	token := "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"

	// Bypass 1: field name public_key holding a real token must still be caught.
	sr := ScanSecrets(bashResult("cat config.txt", "public_key = \""+token+"\""), redact.New())
	if len(sr.Findings) == 0 {
		t.Errorf("bypass 1: token in public_key field was not caught")
	}
	sr = ScanSecrets(bashResult("cat receipt.json", "{\"public_key\":\""+token+"\"}"), redact.New())
	if len(sr.Findings) == 0 {
		t.Errorf("bypass 1: token in JSON public_key field was not caught")
	}

	// Bypass 2: private key body inside PUBLIC KEY markers must still be caught.
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(priv)
	fake := "-----BEGIN PUBLIC KEY-----\n" + base64.StdEncoding.EncodeToString(der) + "\n-----END PUBLIC KEY-----\n"
	sr = ScanSecrets(bashResult("cat weird.pem", fake), redact.New())
	if len(sr.Findings) == 0 {
		t.Errorf("bypass 2: private key inside PUBLIC KEY markers was not caught")
	}
	realPriv := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	sr = ScanSecrets(bashResult("cat key.pem", realPriv), redact.New())
	if len(sr.Findings) == 0 {
		t.Errorf("control: private key PEM was not caught")
	}

	// Bypass 3: secret content read from key.pub / commitwit.pub paths is still scanned.
	for _, p := range []string{"/Users/me/.commitwit/key.pub", ".github/commitwit.pub"} {
		sr = ScanSecrets([]Event{
			{Index: 0, Kind: "tool_use", ToolID: "r1", ToolName: "Read", FilePath: p},
			{Index: 1, Kind: "tool_result", ToolID: "r1", Output: "GITHUB_TOKEN=" + token + "\n"},
		}, redact.New())
		if len(sr.Findings) == 0 {
			t.Errorf("bypass 3: token read from %s was not caught", p)
		}
	}

}
