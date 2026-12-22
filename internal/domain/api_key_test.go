package domain

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestValidateAPIKeyName(t *testing.T) {
	name, err := ValidateAPIKeyName("  Production Key  ")
	if err != nil {
		t.Fatalf("ValidateAPIKeyName() unexpected error: %v", err)
	}
	if name != "Production Key" {
		t.Fatalf("name = %q, want %q", name, "Production Key")
	}

	if _, err := ValidateAPIKeyName("   "); !errors.Is(err, ErrAPIKeyNameRequired) {
		t.Fatalf("blank name err = %v, want ErrAPIKeyNameRequired", err)
	}

	tooLong := strings.Repeat("a", MaxAPIKeyNameLen+1)
	if _, err := ValidateAPIKeyName(tooLong); !errors.Is(err, ErrAPIKeyNameTooLong) {
		t.Fatalf("too-long name err = %v, want ErrAPIKeyNameTooLong", err)
	}

	atLimit := strings.Repeat("é", MaxAPIKeyNameLen)
	if got, err := ValidateAPIKeyName(atLimit); err != nil || got != atLimit {
		t.Fatalf("limit name got=(%q, %v), want (%q, nil)", got, err, atLimit)
	}
}

func TestAPIKeyIsRevoked(t *testing.T) {
	var nilKey *APIKey
	if nilKey.IsRevoked() {
		t.Fatal("nil key should not be reported revoked")
	}

	active := &APIKey{}
	if active.IsRevoked() {
		t.Fatal("active key should not be reported revoked")
	}

	now := time.Now().UTC()
	revoked := &APIKey{RevokedAt: &now}
	if !revoked.IsRevoked() {
		t.Fatal("revoked key should be reported revoked")
	}
}
