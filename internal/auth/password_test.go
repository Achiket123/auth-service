package auth

import (
	"errors"
	"strings"
	"testing"

	"github.com/Achiket123/auth-service/internal/config"
)

func testArgon2Params() config.Argon2Params {
	return config.Argon2Params{
		Memory:      16 * 1024,
		Iterations:  1,
		Parallelism: 1,
		SaltLength:  16,
		KeyLength:   32,
	}
}

func TestHashAndVerifyPassword(t *testing.T) {
	params := testArgon2Params()
	password := "correct-horse-battery-staple"

	hash, err := HashPassword(password, params)
	if err != nil {
		t.Fatalf("HashPassword() error = %v", err)
	}
	if !strings.HasPrefix(hash, "$argon2id$v=19$") {
		t.Fatalf("unexpected hash prefix: %s", hash)
	}

	ok, err := VerifyPassword(password, hash)
	if err != nil {
		t.Fatalf("VerifyPassword() error = %v", err)
	}
	if !ok {
		t.Fatal("VerifyPassword() = false, want true")
	}

	ok, err = VerifyPassword("wrong-password", hash)
	if err != nil {
		t.Fatalf("VerifyPassword(wrong) error = %v", err)
	}
	if ok {
		t.Fatal("VerifyPassword(wrong) = true, want false")
	}
}

func TestHashPasswordUsesPerUserSalt(t *testing.T) {
	params := testArgon2Params()
	password := "same-password-123"

	hash1, err := HashPassword(password, params)
	if err != nil {
		t.Fatalf("first HashPassword() error = %v", err)
	}
	hash2, err := HashPassword(password, params)
	if err != nil {
		t.Fatalf("second HashPassword() error = %v", err)
	}
	if hash1 == hash2 {
		t.Fatal("expected distinct hashes due to per-user random salt")
	}
}

func TestVerifyPasswordInvalidFormats(t *testing.T) {
	cases := []struct {
		name    string
		encoded string
		wantErr error
	}{
		{"empty", "", ErrInvalidHash},
		{"wrong algorithm", "$bcrypt$v=19$m=16384,t=1,p=1$c2FsdA$aGFzaA", ErrInvalidHash},
		{"bad version", "$argon2id$v=99$m=16384,t=1,p=1$c2FsdA$aGFzaA", ErrIncompatibleVersion},
		{"bad params", "$argon2id$v=19$invalid$c2FsdA$aGFzaA", ErrInvalidHash},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ok, err := VerifyPassword("secret123", tc.encoded)
			if ok {
				t.Fatal("expected ok=false")
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestValidateEmailAndPassword(t *testing.T) {
	email, err := ValidateEmail("  Alice@Example.COM ")
	if err != nil {
		t.Fatalf("ValidateEmail() unexpected error: %v", err)
	}
	if email != "alice@example.com" {
		t.Fatalf("email = %q, want %q", email, "alice@example.com")
	}

	for _, bad := range []string{"", "not-an-email", "a@b", "a@b.", "Alice <alice@example.com>", "a b@example.com"} {
		if _, err := ValidateEmail(bad); err == nil {
			t.Errorf("ValidateEmail(%q) expected error, got nil", bad)
		}
	}

	if err := ValidatePassword("1234567"); err == nil {
		t.Error("expected error for 7-char password")
	}
	if err := ValidatePassword("12345678"); err != nil {
		t.Errorf("unexpected error for 8-char password: %v", err)
	}
}
