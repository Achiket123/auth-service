package domain

import "testing"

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
