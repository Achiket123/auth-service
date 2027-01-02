package security

import (
	"strings"
	"testing"
	"time"
)

// RFC 6238 Appendix B test secret: ASCII "12345678901234567890".
const rfc6238Secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"

func TestTOTPCodeAtRFC6238Vectors(t *testing.T) {
	svc := NewTOTPService()
	// Expected values are the last 6 digits of the RFC 6238 8-digit vectors.
	cases := []struct {
		unix int64
		want string
	}{
		{59, "287082"},
		{1111111109, "081804"},
		{1111111111, "050471"},
		{1234567890, "005924"},
		{2000000000, "279037"},
	}
	for _, tc := range cases {
		got, err := svc.CodeAt(rfc6238Secret, time.Unix(tc.unix, 0).UTC())
		if err != nil {
			t.Fatalf("CodeAt(%d): %v", tc.unix, err)
		}
		if got != tc.want {
			t.Fatalf("CodeAt(%d) = %q, want %q", tc.unix, got, tc.want)
		}
	}
}

func TestTOTPVerifyWindowAndCounter(t *testing.T) {
	svc := NewTOTPService()
	now := time.Unix(1234567890, 0).UTC() // counter 41152263
	code, err := svc.CodeAt(rfc6238Secret, now)
	if err != nil {
		t.Fatal(err)
	}
	counter, ok, err := svc.Verify(rfc6238Secret, code, now)
	if err != nil || !ok {
		t.Fatalf("Verify current: ok=%v err=%v", ok, err)
	}
	if counter != 1234567890/30 {
		t.Fatalf("counter = %d, want %d", counter, 1234567890/30)
	}
	// One step of clock skew either side is accepted, with its own counter.
	for _, skew := range []time.Duration{-30 * time.Second, 30 * time.Second} {
		c, ok, err := svc.Verify(rfc6238Secret, code, now.Add(skew))
		if err != nil || !ok || c != counter {
			t.Fatalf("Verify skew %v: counter=%d ok=%v err=%v", skew, c, ok, err)
		}
	}
	// Two steps away is rejected.
	if _, ok, _ := svc.Verify(rfc6238Secret, code, now.Add(90*time.Second)); ok {
		t.Fatal("code accepted outside +-1 step window")
	}
	// Malformed codes are rejected without error.
	for _, bad := range []string{"", "12345", "1234567", "abcdef", "12 456"} {
		if _, ok, err := svc.Verify(rfc6238Secret, bad, now); ok || err != nil {
			t.Fatalf("Verify(%q): ok=%v err=%v, want rejected", bad, ok, err)
		}
	}
}

func TestGenerateSecretAndRecoveryCodes(t *testing.T) {
	svc := NewTOTPService()
	secret, err := svc.GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	if len(secret) != 32 { // 20 bytes base32, no padding
		t.Fatalf("secret length = %d, want 32", len(secret))
	}
	other, err := svc.GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	if secret == other {
		t.Fatal("generated secrets must differ")
	}
	now := time.Now().UTC()
	code, err := svc.CodeAt(secret, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, err := svc.Verify(secret, code, now); err != nil || !ok {
		t.Fatalf("generated secret does not verify: ok=%v err=%v", ok, err)
	}

	codes, hashes, err := svc.GenerateRecoveryCodes(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(codes) != 10 || len(hashes) != 10 {
		t.Fatalf("codes=%d hashes=%d, want 10 each", len(codes), len(hashes))
	}
	seen := map[string]bool{}
	for i, code := range codes {
		if seen[code] {
			t.Fatal("duplicate recovery code")
		}
		seen[code] = true
		if hashes[i] == code || strings.Contains(hashes[i], code) {
			t.Fatal("recovery hash must not contain the code")
		}
		// Normalization: case and separators are ignored when hashing.
		if svc.HashRecoveryCode(strings.ToLower(strings.ReplaceAll(code, "-", " "))) != hashes[i] {
			t.Fatal("recovery code hash normalization mismatch")
		}
	}
}
