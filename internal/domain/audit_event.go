package domain

import (
	"strings"
	"time"
	"unicode/utf8"
)

// Audit event types recorded for security-relevant account actions.
// Values are persisted in audit_events.event_type and returned by GET /audit-log.
const (
	AuditEventUserRegistered            = "user.registered"
	AuditEventLoginSucceeded            = "auth.login_succeeded"
	AuditEventLoginFailed               = "auth.login_failed"
	AuditEventLogout                    = "auth.logout"
	AuditEventEmailVerified             = "auth.email_verified"
	AuditEventVerificationEmailResent   = "auth.verification_email_resent"
	AuditEventPasswordResetRequested    = "auth.password_reset_requested"
	AuditEventPasswordResetCompleted    = "auth.password_reset_completed"
	AuditEventRefreshTokenReuseDetected = "auth.refresh_token_reuse_detected"
	AuditEventSessionRevoked            = "session.revoked"
	AuditEventSessionsRevokedOthers     = "sessions.revoked_others"
	AuditEventAPIKeyCreated             = "api_key.created"
	AuditEventAPIKeyRevoked             = "api_key.revoked"
	AuditEventMFAEnabled                = "mfa.enabled"
	AuditEventMFADisabled               = "mfa.disabled"
	AuditEventMFAChallengeSucceeded     = "auth.mfa_challenge_succeeded"
	AuditEventMFAChallengeFailed        = "auth.mfa_challenge_failed"
)

// Audit resource types identify what an audit event acted on, when applicable.
const (
	AuditResourceSession = "session"
	AuditResourceAPIKey  = "api_key"
	AuditResourceProject = "project"
	AuditResourceMFA     = "mfa"
)

// MaxAuditMetadataValueLen is the maximum number of Unicode characters stored
// for a single audit metadata value.
const MaxAuditMetadataValueLen = 128

var knownAuditEventTypes = map[string]struct{}{
	AuditEventUserRegistered:            {},
	AuditEventLoginSucceeded:            {},
	AuditEventLoginFailed:               {},
	AuditEventLogout:                    {},
	AuditEventEmailVerified:             {},
	AuditEventVerificationEmailResent:   {},
	AuditEventPasswordResetRequested:    {},
	AuditEventPasswordResetCompleted:    {},
	AuditEventRefreshTokenReuseDetected: {},
	AuditEventSessionRevoked:            {},
	AuditEventSessionsRevokedOthers:     {},
	AuditEventAPIKeyCreated:             {},
	AuditEventAPIKeyRevoked:             {},
	AuditEventMFAEnabled:                {},
	AuditEventMFADisabled:               {},
	AuditEventMFAChallengeSucceeded:     {},
	AuditEventMFAChallengeFailed:        {},
}

// auditMetadataAllowlist is the complete set of metadata keys that may be
// persisted on an audit event. Anything else is dropped during normalization,
// so passwords, tokens, API keys, hashes, and authorization values can never
// reach the audit log even if a caller passes them by mistake.
var auditMetadataAllowlist = map[string]struct{}{
	"provider":      {},
	"method":        {},
	"reason":        {},
	"revoked_count": {},
	"project_id":    {},
	"key_prefix":    {},
	"key_last4":     {},
}

// AuditEvent is one append-only record of a security-relevant account action.
// It never carries passwords, plaintext tokens, API keys, or hashes; Metadata
// is restricted to an allowlist of safe keys by NormalizeAuditEvent.
type AuditEvent struct {
	ID           string
	UserID       string // empty when the actor could not be resolved to an account
	Email        string // normalized account or attempted email, when known
	EventType    string
	ResourceType string
	ResourceID   string
	IPAddress    string
	UserAgent    string
	Metadata     map[string]string
	CreatedAt    time.Time
}

// IsKnownAuditEventType reports whether eventType is a recognized audit event type.
func IsKnownAuditEventType(eventType string) bool {
	_, ok := knownAuditEventTypes[eventType]
	return ok
}

// NormalizeAuditEvent returns a copy of event with client metadata sanitized
// (same rules as session metadata) and Metadata reduced to allowlisted keys
// with control characters stripped and values truncated. The input is not mutated.
func NormalizeAuditEvent(event *AuditEvent) *AuditEvent {
	if event == nil {
		return nil
	}
	out := *event
	out.UserID = strings.TrimSpace(event.UserID)
	out.Email = strings.ToLower(strings.TrimSpace(event.Email))
	out.EventType = strings.TrimSpace(event.EventType)
	out.ResourceType = strings.TrimSpace(event.ResourceType)
	out.ResourceID = strings.TrimSpace(event.ResourceID)

	meta := NormalizeSessionMetadata(SessionMetadata{
		UserAgent: event.UserAgent,
		IPAddress: event.IPAddress,
	})
	out.UserAgent = meta.UserAgent
	out.IPAddress = meta.IPAddress

	out.Metadata = sanitizeAuditMetadata(event.Metadata)
	return &out
}

func sanitizeAuditMetadata(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for key, value := range in {
		key = strings.ToLower(strings.TrimSpace(key))
		if _, ok := auditMetadataAllowlist[key]; !ok {
			continue
		}
		if cleaned := sanitizeAuditMetadataValue(value); cleaned != "" {
			out[key] = cleaned
		}
	}
	return out
}

func sanitizeAuditMetadataValue(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))
	count := 0
	for _, r := range strings.TrimSpace(raw) {
		if r < 0x20 || r == 0x7f {
			continue
		}
		if count >= MaxAuditMetadataValueLen {
			break
		}
		b.WriteRune(r)
		count++
	}
	if utf8.RuneCountInString(b.String()) == 0 {
		return ""
	}
	return strings.TrimSpace(b.String())
}
