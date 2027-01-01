package domain

import (
	"strings"
	"testing"
)

func TestNormalizeAuditEventDropsSecretMetadata(t *testing.T) {
	event := &AuditEvent{
		UserID:    " user-1 ",
		Email:     " Alice@Example.COM ",
		EventType: AuditEventLoginFailed,
		IPAddress: "203.0.113.10:443",
		UserAgent: "TestAgent/1.0\r\nInjected: header",
		Metadata: map[string]string{
			"provider":      "local",
			"reason":        "invalid_password",
			"password":      "correct-horse-battery",
			"token":         "raw-refresh-token",
			"refresh_token": "raw-refresh-token",
			"api_key":       "ak_secret_value",
			"key_hash":      "deadbeef",
			"authorization": "Bearer secret",
			"unknown_key":   "whatever",
		},
	}

	out := NormalizeAuditEvent(event)

	if out.UserID != "user-1" || out.Email != "alice@example.com" {
		t.Fatalf("normalized identity = %q/%q", out.UserID, out.Email)
	}
	if out.IPAddress != "203.0.113.10" {
		t.Fatalf("ip = %q, want host without port", out.IPAddress)
	}
	if strings.ContainsAny(out.UserAgent, "\r\n") {
		t.Fatalf("user agent contains control characters: %q", out.UserAgent)
	}
	if len(out.Metadata) != 2 || out.Metadata["provider"] != "local" || out.Metadata["reason"] != "invalid_password" {
		t.Fatalf("metadata = %v, want only allowlisted provider/reason", out.Metadata)
	}
	for _, secret := range []string{"correct-horse-battery", "raw-refresh-token", "ak_secret_value", "deadbeef", "Bearer secret"} {
		for key, value := range out.Metadata {
			if strings.Contains(value, secret) {
				t.Fatalf("metadata[%q] leaked secret %q", key, secret)
			}
		}
	}
	// Input must not be mutated.
	if len(event.Metadata) != 9 {
		t.Fatalf("input metadata mutated: %v", event.Metadata)
	}
}

func TestNormalizeAuditEventTruncatesMetadataValues(t *testing.T) {
	out := NormalizeAuditEvent(&AuditEvent{
		EventType: AuditEventAPIKeyCreated,
		Metadata:  map[string]string{"project_id": strings.Repeat("x", MaxAuditMetadataValueLen+50)},
	})
	if got := len([]rune(out.Metadata["project_id"])); got != MaxAuditMetadataValueLen {
		t.Fatalf("metadata value length = %d, want %d", got, MaxAuditMetadataValueLen)
	}
}

func TestIsKnownAuditEventType(t *testing.T) {
	for _, eventType := range []string{
		AuditEventUserRegistered,
		AuditEventLoginSucceeded,
		AuditEventLoginFailed,
		AuditEventLogout,
		AuditEventEmailVerified,
		AuditEventVerificationEmailResent,
		AuditEventPasswordResetRequested,
		AuditEventPasswordResetCompleted,
		AuditEventRefreshTokenReuseDetected,
		AuditEventSessionRevoked,
		AuditEventSessionsRevokedOthers,
		AuditEventAPIKeyCreated,
		AuditEventAPIKeyRevoked,
	} {
		if !IsKnownAuditEventType(eventType) {
			t.Fatalf("event type %q should be known", eventType)
		}
	}
	for _, eventType := range []string{"", "auth.login", "user.deleted", "LOGIN_SUCCEEDED"} {
		if IsKnownAuditEventType(eventType) {
			t.Fatalf("event type %q should be unknown", eventType)
		}
	}
}
