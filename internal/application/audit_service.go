package application

import (
	"context"

	"github.com/Achiket123/auth-service/internal/domain"
)

// Audit log page-size bounds for the owner-scoped list endpoint.
const (
	DefaultAuditLogLimit = 50
	MaxAuditLogLimit     = 200
)

// AuditService records security-relevant account actions and lists a user's
// own audit events. Recording is best-effort at call sites (see recordAudit):
// an audit-store failure never blocks or rolls back the auth action itself,
// which has usually already committed by the time the event is written.
type AuditService struct {
	audit AuditRepository
}

// NewAuditService constructs an AuditService from an AuditRepository port.
// A nil repository disables recording and returns empty lists.
func NewAuditService(audit AuditRepository) *AuditService {
	return &AuditService{audit: audit}
}

// Record normalizes and persists one audit event. Unknown event types are
// rejected so typos cannot silently pollute the log.
func (s *AuditService) Record(ctx context.Context, event *domain.AuditEvent) error {
	if s == nil || s.audit == nil || event == nil {
		return nil
	}
	normalized := domain.NormalizeAuditEvent(event)
	if !domain.IsKnownAuditEventType(normalized.EventType) {
		return domain.ErrUnknownAuditEventType
	}
	return s.audit.RecordAuditEvent(ctx, normalized)
}

// ListOwn returns the most recent audit events belonging to userID, newest
// first. Events recorded against other accounts (or no account) are never
// returned. A limit <= 0 uses DefaultAuditLogLimit; larger values are capped
// at MaxAuditLogLimit.
func (s *AuditService) ListOwn(ctx context.Context, userID string, limit int) ([]*domain.AuditEvent, error) {
	if s == nil || s.audit == nil {
		return []*domain.AuditEvent{}, nil
	}
	if limit <= 0 {
		limit = DefaultAuditLogLimit
	}
	if limit > MaxAuditLogLimit {
		limit = MaxAuditLogLimit
	}
	events, err := s.audit.ListAuditEventsByUser(ctx, userID, limit)
	if err != nil {
		return nil, err
	}
	if events == nil {
		events = []*domain.AuditEvent{}
	}
	return events, nil
}

// auditRecorder is the shared best-effort recording helper used by the auth,
// session, and API key services. It is nil-safe so services constructed
// without an audit repository simply skip recording.
type auditRecorder struct {
	audit AuditRepository
}

func (r auditRecorder) record(ctx context.Context, event *domain.AuditEvent) {
	if r.audit == nil || event == nil {
		return
	}
	normalized := domain.NormalizeAuditEvent(event)
	if !domain.IsKnownAuditEventType(normalized.EventType) {
		return
	}
	// Best-effort: the audited action has already succeeded, so an audit
	// write failure must not turn it into a client-visible error.
	_ = r.audit.RecordAuditEvent(ctx, normalized)
}

// recordForUser records an event for a resolved account with client metadata.
func (r auditRecorder) recordForUser(ctx context.Context, user *domain.User, eventType string, meta domain.SessionMetadata, metadata map[string]string) {
	if user == nil {
		return
	}
	r.record(ctx, &domain.AuditEvent{
		UserID:    user.ID,
		Email:     user.Email,
		EventType: eventType,
		IPAddress: meta.IPAddress,
		UserAgent: meta.UserAgent,
		Metadata:  metadata,
	})
}
