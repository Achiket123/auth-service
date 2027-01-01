package httpapi

import (
	"net/http"
	"strconv"
)

// handleListAuditLog returns the authenticated user's own audit events,
// newest first. Optional ?limit= bounds the page size (default 50, max 200);
// other users' events and anonymous attempts are never included.
func (s *Server) handleListAuditLog(w http.ResponseWriter, r *http.Request) {
	claims, ok := claimsFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	limit := 0
	if raw := r.URL.Query().Get("limit"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed <= 0 {
			writeError(w, http.StatusBadRequest, "limit must be a positive integer")
			return
		}
		limit = parsed
	}

	events, err := s.audit.ListOwn(r.Context(), claims.Subject, limit)
	if err != nil {
		s.logger.Error("list audit log failed", "error", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	writeJSON(w, http.StatusOK, toAuditLogResponse(events))
}
