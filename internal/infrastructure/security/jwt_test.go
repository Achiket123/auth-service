package security

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestIssueAndVerifyAccessToken(t *testing.T) {
	secret := "super-secret-signing-key-for-tests"
	userID := "11111111-2222-3333-4444-555555555555"
	email := "alice@example.com"

	token, err := IssueAccessToken(userID, email, secret, 15*time.Minute)
	if err != nil {
		t.Fatalf("IssueAccessToken() error = %v", err)
	}

	claims, err := VerifyAccessToken(token, secret)
	if err != nil {
		t.Fatalf("VerifyAccessToken() error = %v", err)
	}

	if claims.Subject != userID {
		t.Errorf("sub = %q, want %q", claims.Subject, userID)
	}
	if claims.Email != email {
		t.Errorf("email = %q, want %q", claims.Email, email)
	}
	if claims.ID == "" {
		t.Error("jti should be non-empty")
	}
	if claims.IssuedAt == nil || claims.ExpiresAt == nil {
		t.Fatal("iat and exp must be set")
	}
	if gotTTL := claims.ExpiresAt.Time.Sub(claims.IssuedAt.Time); gotTTL != 15*time.Minute {
		t.Errorf("ttl = %v, want 15m", gotTTL)
	}
}

func TestVerifyAccessTokenExpired(t *testing.T) {
	secret := "super-secret-signing-key-for-tests"
	past := time.Now().Add(-30 * time.Minute)

	token, err := issueAccessTokenAt("user-1", "alice@example.com", "", secret, 15*time.Minute, past)
	if err != nil {
		t.Fatalf("issueAccessTokenAt() error = %v", err)
	}

	if _, err := VerifyAccessToken(token, secret); err == nil {
		t.Fatal("expected error for expired token, got nil")
	}
}

func TestVerifyAccessTokenTamperingAndWrongSecret(t *testing.T) {
	secret := "super-secret-signing-key-for-tests"
	token, err := IssueAccessToken("user-1", "alice@example.com", secret, 15*time.Minute)
	if err != nil {
		t.Fatalf("IssueAccessToken() error = %v", err)
	}

	if _, err := VerifyAccessToken(token, "wrong-secret"); err == nil {
		t.Fatal("expected verification failure with wrong secret")
	}

	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("expected 3 JWT parts, got %d", len(parts))
	}

	// Tamper with the payload claims while keeping the original signature.
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	var payload map[string]any
	if err := json.Unmarshal(payloadBytes, &payload); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	payload["sub"] = "attacker-id"
	tamperedBytes, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	tamperedToken := parts[0] + "." + base64.RawURLEncoding.EncodeToString(tamperedBytes) + "." + parts[2]

	if _, err := VerifyAccessToken(tamperedToken, secret); err == nil {
		t.Fatal("expected verification failure for tampered payload")
	}

	// Attempt alg=none downgrade attack.
	noneHeader := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	noneToken := noneHeader + "." + parts[1] + "."
	if _, err := VerifyAccessToken(noneToken, secret); err == nil {
		t.Fatal("expected verification failure for alg=none token")
	}
}

func TestJWTServiceIssueAndVerifySessionID(t *testing.T) {
	svc := NewJWTService("super-secret-signing-key-for-tests")
	userID := "11111111-2222-3333-4444-555555555555"
	sessionID := "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"

	token, err := svc.Issue(userID, "alice@example.com", sessionID, 15*time.Minute)
	if err != nil {
		t.Fatalf("Issue() error = %v", err)
	}

	claims, err := svc.Verify(token)
	if err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
	if claims.Subject != userID {
		t.Errorf("Subject = %q, want %q", claims.Subject, userID)
	}
	if claims.SessionID != sessionID {
		t.Errorf("SessionID = %q, want %q", claims.SessionID, sessionID)
	}

	// Legacy token without sid claim still verifies with empty SessionID.
	legacyToken, err := IssueAccessToken(userID, "alice@example.com", "super-secret-signing-key-for-tests", 15*time.Minute)
	if err != nil {
		t.Fatalf("IssueAccessToken() error = %v", err)
	}
	legacyClaims, err := svc.Verify(legacyToken)
	if err != nil {
		t.Fatalf("Verify(legacy) error = %v", err)
	}
	if legacyClaims.SessionID != "" {
		t.Errorf("legacy SessionID = %q, want empty", legacyClaims.SessionID)
	}
}
