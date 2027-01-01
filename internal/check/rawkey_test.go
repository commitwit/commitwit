package check

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"testing"

	"github.com/commitwit/commitwit/internal/redact"
)

func TestRawBase64PublicKeyFieldExempt(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	b64 := base64.StdEncoding.EncodeToString(pub)
	unpadded := base64.RawStdEncoding.EncodeToString(pub)
	for _, v := range []string{b64, unpadded} {
		for _, text := range []string{
			"{\"algorithm\":\"ed25519\",\"public_key\":\"" + v + "\",\"signature\":\"s\"}",
			"public_key = \"" + v + "\"",
		} {
			sr := ScanSecrets(bashResult("cat receipt.json", text), redact.New())
			if len(sr.Findings) != 0 {
				t.Errorf("raw base64 public key in public_key field flagged: %+v", sr.Findings)
			}
		}
	}

	sr := ScanSecretsExempting(bashResult("echo", "API_KEY="+b64), redact.New(), b64)
	if len(sr.Findings) != 0 {
		t.Errorf("active public key flagged: %+v", sr.Findings)
	}

	sr = ScanSecrets(bashResult("cat", "public_key = \"gh" + "p_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8\""), redact.New())
	if len(sr.Findings) == 0 {
		t.Errorf("token in public_key field was not caught")
	}
}
