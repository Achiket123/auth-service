package postgres

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/Achiket123/auth-service/internal/domain"
)

// RecordAuditEvent inserts one normalized audit event. Empty user, email,
// resource, and client fields are stored as NULL. Metadata is expected to
// have passed domain.NormalizeAuditEvent, so it contains only allowlisted,
// non-secret keys.
func (s *Store) RecordAuditEvent(ctx context.Context, event *domain.AuditEvent) error {
	metadata := event.Metadata
	if metadata == nil {
		metadata = map[string]string{}
	}
	metadataJSON, err := json.Marshal(metadata)
	if err != nil {
		return fmt.Errorf("marshal audit metadata: %w", err)
	}

	const query = `
		INSERT INTO audit_events
			(user_id, email, event_type, resource_type, resource_id, ip_address, user_agent, metadata)
		VALUES (NULLIF($1, '')::uuid, NULLIF($2, ''), $3, NULLIF($4, ''), NULLIF($5, ''),
		        NULLIF($6, ''), NULLIF($7, ''), $8::jsonb)`

	if _, err := s.pool.Exec(ctx, query,
		event.UserID, event.Email, event.EventType,
		event.ResourceType, event.ResourceID,
		event.IPAddress, event.UserAgent, string(metadataJSON),
	); err != nil {
		return fmt.Errorf("insert audit event: %w", err)
	}
	return nil
}

// ListAuditEventsByUser returns up to limit audit events owned by userID,
// newest first. Events with no owner or a different owner are never returned.
func (s *Store) ListAuditEventsByUser(ctx context.Context, userID string, limit int) ([]*domain.AuditEvent, error) {
	const query = `
		SELECT id::text, user_id::text, email, event_type, resource_type, resource_id,
		       ip_address, user_agent, metadata, created_at
		FROM audit_events
		WHERE user_id = $1::uuid
		ORDER BY created_at DESC, id DESC
		LIMIT $2`

	rows, err := s.pool.Query(ctx, query, userID, limit)
	if err != nil {
		return nil, fmt.Errorf("list audit events: %w", err)
	}
	defer rows.Close()

	events := make([]*domain.AuditEvent, 0)
	for rows.Next() {
		var event domain.AuditEvent
		var userIDValue, email, resourceType, resourceID, ipAddress, userAgent *string
		var metadataJSON []byte
		if err := rows.Scan(
			&event.ID, &userIDValue, &email, &event.EventType,
			&resourceType, &resourceID, &ipAddress, &userAgent,
			&metadataJSON, &event.CreatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan audit event: %w", err)
		}
		if userIDValue != nil {
			event.UserID = *userIDValue
		}
		if email != nil {
			event.Email = *email
		}
		if resourceType != nil {
			event.ResourceType = *resourceType
		}
		if resourceID != nil {
			event.ResourceID = *resourceID
		}
		if ipAddress != nil {
			event.IPAddress = *ipAddress
		}
		if userAgent != nil {
			event.UserAgent = *userAgent
		}
		event.Metadata = map[string]string{}
		if len(metadataJSON) > 0 {
			if err := json.Unmarshal(metadataJSON, &event.Metadata); err != nil {
				return nil, fmt.Errorf("decode audit metadata: %w", err)
			}
		}
		events = append(events, &event)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate audit events: %w", err)
	}
	return events, nil
}
