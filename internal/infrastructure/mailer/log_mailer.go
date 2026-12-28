package mailer

import (
	"context"
	"log/slog"

	"github.com/Achiket123/auth-service/internal/application"
)

var _ application.Mailer = (*LogMailer)(nil)

// LogMailer is a development/no-op Mailer implementation that writes verification
// and password reset tokens and links to the structured logger instead of sending
// real email.
type LogMailer struct {
	logger *slog.Logger
}

// NewLogMailer constructs a LogMailer using the provided logger (or slog.Default if nil).
func NewLogMailer(logger *slog.Logger) *LogMailer {
	if logger == nil {
		logger = slog.Default()
	}
	return &LogMailer{logger: logger}
}

// SendVerificationEmail logs the email verification token and link.
func (m *LogMailer) SendVerificationEmail(_ context.Context, toEmail, token, verifyURL string) error {
	m.logger.Info("dev mailer: email verification requested",
		"to", toEmail,
		"token", token,
		"verify_url", verifyURL,
	)
	return nil
}

// SendPasswordResetEmail logs the password reset token and link.
func (m *LogMailer) SendPasswordResetEmail(_ context.Context, toEmail, token, resetURL string) error {
	m.logger.Info("dev mailer: password reset requested",
		"to", toEmail,
		"token", token,
		"reset_url", resetURL,
	)
	return nil
}
