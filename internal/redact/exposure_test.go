package redact

import (
	"encoding/base64"
	"strings"
	"testing"
)

func checkExposureCases(t *testing.T, clean []string, detected []string, env bool) {
	t.Helper()
	for _, s := range clean {
		if ms := FindExposure(s, env); len(ms) != 0 {
			t.Errorf("expected no exposure for %q, got %v", s, types(ms))
		}
	}
	for _, s := range detected {
		if ms := FindExposure(s, env); len(ms) == 0 {
			t.Errorf("expected exposure for %q", s)
		}
	}
}

func testB64(n int, seed int) string {
	b := make([]byte, n)
	x := uint32(seed + 1)
	for i := range b {
		x = x*1664525 + 1013904223
		b[i] = byte(x >> 24)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func TestExposurePackageIntegrityHashes(t *testing.T) {
	s512 := strings.TrimSuffix(testB64(64, 1), "=")
	goSum := testB64(32, 2)
	clean := []string{
		"\"integrity\": \"sha512-" + testB64(64, 1) + "\"",
		"integrity: sha512-" + s512,
		"integrity: sha384-" + testB64(48, 3),
		"integrity: sha256-" + testB64(32, 4),
		"example.org/mod v1.0.0 h1:" + goSum,
	}
	random := "Zq8vT3mK9pL2xR7wB5nC1dF6gH4jS0yA"
	detected := []string{
		"signing = " + random + "E8uV2",
		"integrity: sha512-" + random + "E8uV2",
		"otherh1:" + goSum,
		"value: " + goSum,
	}
	for _, env := range []bool{false, true} {
		checkExposureCases(t, nil, detected, env)
	}
	checkExposureCases(t, clean, nil, false)
	checkExposureCases(t, []string{"PACKAGE_HASH=sha512-" + testB64(64, 1)}, nil, true)

	// A provider-specific secret next to a public hash is still detected.
	token := "ghp_" + strings.Repeat("aB3dE5fG7", 4)
	checkExposureCases(t, nil, []string{clean[0] + " " + token}, false)
}

func TestExposureImageAndDataBlobs(t *testing.T) {
	enc := func(prefix []byte) string {
		data := append([]byte{}, prefix...)
		for i := 0; i < 100; i++ {
			data = append(data, byte((i*73+i*i*11+19)%256))
		}
		return base64.StdEncoding.EncodeToString(data)
	}
	png := enc([]byte("\x89PNG\r\n\x1a\n"))
	jpeg := enc([]byte("\xff\xd8\xff\xe0"))
	gif := enc([]byte("GIF89a"))
	blob := testB64(96, 8)
	clean := []string{
		"image: " + png,
		"thumbnail: " + jpeg,
		"gif: " + gif,
		"src: data:application/octet-stream;base64," + blob,
	}
	checkExposureCases(t, clean, []string{"blob: " + blob}, false)
	checkExposureCases(t, []string{"BLOB=data:application/octet-stream;base64," + blob}, []string{"BLOB=" + blob}, true)

	token := "ghp_" + strings.Repeat("aB3dE5fG7", 4)
	checkExposureCases(t, nil, []string{"data:text/plain;base64," + token}, false)
}

func TestExposureTemplatePlaceholders(t *testing.T) {
	values := []string{"your-key-here", "changeme", "xxx", "XXXXXXXX", "<token>", "<password>"}
	for _, v := range values {
		clean := []string{
			"host=db.internal dbname=app password=" + v,
			"password=" + v + " host=db.internal",
			"postgres://user:" + v + "@db.internal/app",
			"https://user:" + v + "@svc.internal/api",
		}
		checkExposureCases(t, clean, nil, false)
		checkExposureCases(t, []string{"API_KEY=" + v}, nil, true)
	}
	checkExposureCases(t, nil, []string{
		"postgres://user:changeme-Q8vR2mK7@db.internal/app",
		"host=db.internal password=your-Q8vR2mK7pL",
	}, false)
	checkExposureCases(t, nil, []string{"API_KEY=your-key-Q8vR2mK7pL"}, true)
}

func TestExposureNonceAndCSRFPlaceholders(t *testing.T) {
	checkExposureCases(t, []string{
		"nonce: test-nonce",
		"csrf: <csrf-token>",
		"nonce = \"test-nonce-placeholder-0123456789\"",
		"csrf_token = \"placeholder-csrf-token-0123456789abcdef\"",
	}, []string{
		"nonce = \"test-nonce-" + "Zq8vT3mK9pL2xR7wB5nC1dF6gH4jS0yA\"",
		"csrf_token = \"Zq8vT3mK9pL2xR7wB5nC1dF6gH4jS0yA\"",
	}, false)
}

func TestExposureMaskedProviderTokens(t *testing.T) {
	x := func(n int) string { return strings.Repeat("X", n) }
	clean := []string{
		"sk-...", "sk-abc123DEF456...", "ghp_XXXX",
		"sk-" + x(32), "sk-proj-" + x(24), "sk-ant-api03-" + x(24),
		"ghp_" + x(36), "github_pat_" + x(12) + "_" + x(20),
		"AKIA" + x(16), "sk_test_" + x(24), "xoxb-" + x(12), "AIza" + x(35),
	}
	detected := []string{
		"sk-" + x(31) + "Q",
		"ghp_" + x(35) + "Q",
		"AKIA" + x(15) + "Q",
	}
	checkExposureCases(t, clean, detected, false)
	checkExposureCases(t, []string{"GITHUB_TOKEN=ghp_" + x(36)}, nil, true)
}

func TestExposureJWTioExample(t *testing.T) {
	parts := strings.Split(jwtIOExample, ".")
	changedSig := parts[0] + "." + parts[1] + "." + "A" + parts[2][1:]
	changedPayload := parts[0] + "." + base64.RawURLEncoding.EncodeToString([]byte("{\"sub\":\"another-user\"}")) + "." + parts[2]
	checkExposureCases(t, []string{
		jwtIOExample,
		"Authorization: Bearer " + jwtIOExample,
		"token: " + jwtIOExample + ".",
		"token: " + jwtIOExample,
	}, []string{
		"token: " + changedSig,
		"token: " + changedPayload,
		jwtIOExample + "Extra",
	}, false)
	checkExposureCases(t, []string{"JWT=" + jwtIOExample}, []string{"JWT=" + changedSig}, true)
}

func TestExposureStripePublishableKeys(t *testing.T) {
	suffix := "Zq8vT3mK9pL2xR7wB5nC1dF6gH4jS0yA"
	for _, prefix := range []string{"pk_test_", "pk_live_"} {
		checkExposureCases(t, []string{prefix + suffix, "key: " + prefix + suffix}, nil, false)
		checkExposureCases(t, []string{"STRIPE_KEY=" + prefix + suffix}, nil, true)
	}
	for _, prefix := range []string{"sk_test_", "sk_live_", "rk_test_", "rk_live_"} {
		ms := FindExposure(prefix+suffix, false)
		if !has(ms, TypeStripe) {
			t.Errorf("%s: got %v, want stripe_key", prefix, types(ms))
		}
	}
}

func TestExposureLocalDatabaseFakePasswords(t *testing.T) {
	checkExposureCases(t, []string{
		"postgres://postgres:postgres@localhost",
		"postgres://postgres:postgres@localhost\nnext",
		"postgresql://app:password@localhost:5432/app",
		"mysql://root:example@127.0.0.1:3306/app",
		"mongodb://admin:password@[::1]/admin",
		"host=localhost dbname=app user=postgres password=password",
	}, []string{
		"postgres://postgres:postgres@db.internal/app",
		"postgresql://app:password@db.internal:5432/app",
		"mysql://root:example@localhost.internal/app",
		"postgres://app:Q8vR2mK7pL@localhost/app",
		"postgres://app:password@localhost@db.internal/app",
		"host=db.internal dbname=app password=password",
		"host=localhost dbname=app password=Q8vR2mK7pL",
	}, false)
	checkExposureCases(t,
		[]string{"DATABASE_URL=postgres://postgres:postgres@localhost/app"},
		[]string{"DATABASE_URL=postgres://postgres:postgres@db.internal/app"}, true)
}

func TestExposurePublicIdentifiersAndBareTokens(t *testing.T) {
	hex := func(n int) string { return strings.Repeat("0123456789abcdef", 8)[:n] }
	checkExposureCases(t, []string{
		"id: 123e4567-e89b-42d3-a456-426614174000",
		"commit: " + hex(40),
		"sha256: " + hex(64),
		"sha512: " + hex(128),
		"image: nginx@sha256:" + hex(64),
		"!function(){return \"" + "Zq8vT3mK9pL2xR7wB5nC1dF6gH4jS0yA" + "\"}();",
	}, []string{
		"signing: Zq8vT3mK9pL2xR7wB5nC1dF6gH4jS0yA",
	}, false)
}

func TestExposureExclusionsPreserveDefaultRedaction(t *testing.T) {
	s := "key: pk_test_" + "Zq8vT3mK9pL2xR7wB5nC1dF6gH4jS0yA"
	if ms := Find(s, false); !has(ms, TypeStripe) {
		t.Errorf("default redaction changed: %v", types(ms))
	}
}
