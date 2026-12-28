package mailer

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
)

func TestLogMailerLogsTokensAndLinks(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, nil))
	m := NewLogMailer(logger)

	if err := m.SendVerificationEmail(context.Background(), "alice@example.com", "ver-tok-123", "http://localhost:8080/auth/verify-email?token=ver-tok-123"); err != nil {
		t.Fatalf("SendVerificationEmail() unexpected error: %v", err)
	}
	if err := m.SendPasswordResetEmail(context.Background(), "alice@example.com", "rst-tok-456", "http://localhost:8080/auth/reset-password?token=rst-tok-456"); err != nil {
		t.Fatalf("SendPasswordResetEmail() unexpected error: %v", err)
	}

	out := buf.String()
	for _, want := range []string{
		"alice@example.com",
		"ver-tok-123",
		"http://localhost:8080/auth/verify-email?token=ver-tok-123",
		"rst-tok-456",
		"http://localhost:8080/auth/reset-password?token=rst-tok-456",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("log output missing %q: %s", want, out)
		}
	}
}
