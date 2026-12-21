package security

import (
	"encoding/base64"
	"testing"
)

func TestGenerateAndHashRefreshToken(t *testing.T) {
	raw1, hash1, err := GenerateRefreshToken()
	if err != nil {
		t.Fatalf("GenerateRefreshToken() error = %v", err)
	}

	decoded, err := base64.RawURLEncoding.DecodeString(raw1)
	if err != nil {
		t.Fatalf("raw token is not valid base64url: %v", err)
	}
	if len(decoded) != 32 {
		t.Fatalf("decoded length = %d bytes, want 32", len(decoded))
	}

	if len(hash1) != 64 {
		t.Fatalf("SHA-256 hex length = %d, want 64", len(hash1))
	}
	if hash1 != HashRefreshToken(raw1) {
		t.Fatal("HashRefreshToken() is not deterministic")
	}

	raw2, hash2, err := GenerateRefreshToken()
	if err != nil {
		t.Fatalf("second GenerateRefreshToken() error = %v", err)
	}
	if raw1 == raw2 {
		t.Fatal("expected distinct random refresh tokens")
	}
	if hash1 == hash2 {
		t.Fatal("expected distinct hashes for distinct refresh tokens")
	}
}
