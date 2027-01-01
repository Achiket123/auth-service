package application

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/Achiket123/auth-service/internal/domain"
)

// SessionInfo represents an active user session annotated with whether it matches the caller's token.
type SessionInfo struct {
	Session   *domain.Session
	IsCurrent bool
}

// SessionService implements owner-only refresh-token session listing and revocation.
type SessionService struct {
	sessions SessionRepository
	audit    auditRecorder
}

// NewSessionService constructs a SessionService from a SessionRepository port.
func NewSessionService(sessions SessionRepository, audit AuditRepository) *SessionService {
	return &SessionService{sessions: sessions, audit: auditRecorder{audit: audit}}
}

// ListActive returns all active (unrevoked, unexpired) sessions belonging to userID,
// marking the session matching currentSessionID as current.
func (s *SessionService) ListActive(ctx context.Context, userID, currentSessionID string) ([]SessionInfo, error) {
	sessions, err := s.sessions.ListActiveSessions(ctx, userID, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	out := make([]SessionInfo, len(sessions))
	for i, sess := range sessions {
		out[i] = SessionInfo{
			Session:   sess,
			IsCurrent: currentSessionID != "" && sess.ID == currentSessionID,
		}
	}
	return out, nil
}

// Revoke revokes the specified session family if owned by userID and currently active.
// Returns domain.ErrNotFound for missing, expired, already-revoked, or other users' sessions.
func (s *SessionService) Revoke(ctx context.Context, sessionID, userID string, meta domain.SessionMetadata) error {
	if err := s.sessions.RevokeSessionByID(ctx, sessionID, userID); err != nil {
		return err
	}
	s.audit.record(ctx, &domain.AuditEvent{
		UserID:       userID,
		EventType:    domain.AuditEventSessionRevoked,
		ResourceType: domain.AuditResourceSession,
		ResourceID:   sessionID,
		IPAddress:    meta.IPAddress,
		UserAgent:    meta.UserAgent,
	})
	return nil
}

// RevokeOthers revokes all active sessions for userID except currentSessionID.
// Returns the number of distinct active sessions revoked.
func (s *SessionService) RevokeOthers(ctx context.Context, userID, currentSessionID string, meta domain.SessionMetadata) (int64, error) {
	if currentSessionID == "" {
		return 0, domain.ErrSessionIDMissing
	}
	count, err := s.sessions.RevokeOtherSessions(ctx, userID, currentSessionID)
	if err != nil {
		return 0, err
	}
	s.audit.record(ctx, &domain.AuditEvent{
		UserID:       userID,
		EventType:    domain.AuditEventSessionsRevokedOthers,
		ResourceType: domain.AuditResourceSession,
		ResourceID:   currentSessionID,
		IPAddress:    meta.IPAddress,
		UserAgent:    meta.UserAgent,
		Metadata:     map[string]string{"revoked_count": strconv.FormatInt(count, 10)},
	})
	return count, nil
}

// LogoutCurrent revokes the caller's current session identified by currentSessionID.
// Calling LogoutCurrent when the session is already revoked or expired succeeds idempotently.
func (s *SessionService) LogoutCurrent(ctx context.Context, userID, currentSessionID string, meta domain.SessionMetadata) error {
	if currentSessionID == "" {
		return domain.ErrSessionIDMissing
	}
	if err := s.sessions.RevokeSessionByID(ctx, currentSessionID, userID); err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			// Already revoked or expired: idempotent success, no new event.
			return nil
		}
		return err
	}
	s.audit.record(ctx, &domain.AuditEvent{
		UserID:       userID,
		EventType:    domain.AuditEventLogout,
		ResourceType: domain.AuditResourceSession,
		ResourceID:   currentSessionID,
		IPAddress:    meta.IPAddress,
		UserAgent:    meta.UserAgent,
		Metadata:     map[string]string{"method": "current_session"},
	})
	return nil
}
