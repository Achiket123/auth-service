package security

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/Achiket123/auth-service/internal/domain"
)

func TestGenerateAndHashAPIKey(t *testing.T) {
	raw1, prefix1, last4_1, hash1, err := GenerateAPIKey()
	if err != nil {
		t.Fatalf("GenerateAPIKey() error = %v", err)
	}

	if !strings.HasPrefix(raw1, domain.APIKeyPrefix) {
		t.Fatalf("raw key %q missing prefix %q", raw1, domain.APIKeyPrefix)
	}

	encoded := strings.TrimPrefix(raw1, domain.APIKeyPrefix)
	decoded, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatalf("key body is not valid base64url: %v", err)
	}
	if len(decoded) != 32 {
		t.Fatalf("decoded key length = %d bytes, want 32", len(decoded))
	}

	if !strings.HasPrefix(raw1, prefix1) || len(prefix1) != len(domain.APIKeyPrefix)+8 {
		t.Fatalf("unexpected prefix %q for key %q", prefix1, raw1)
	}
	if !strings.HasSuffix(raw1, last4_1) || len(last4_1) != 4 {
		t.Fatalf("unexpected last4 %q for key %q", last4_1, raw1)
	}
	if len(hash1) != 64 {
		t.Fatalf("SHA-256 hex length = %d, want 64", len(hash1))
	}
	if hash1 != HashAPIKey(raw1) {
		t.Fatal("HashAPIKey() is not deterministic")
	}
	if hash1 == raw1 {
		t.Fatal("hash must not equal plaintext key")
	}

	raw2, _, _, hash2, err := GenerateAPIKey()
	if err != nil {
		t.Fatalf("second GenerateAPIKey() error = %v", err)
	}
	if raw1 == raw2 {
		t.Fatal("expected distinct random API keys")
	}
	if hash1 == hash2 {
		t.Fatal("expected distinct hashes for distinct API keys")
	}
}
