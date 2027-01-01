package httpapi

import (
	"errors"
	"net/http"
	"net/netip"
	"strings"

	"github.com/Achiket123/auth-service/internal/domain"
	"github.com/google/uuid"
)

func sessionMetadataFromRequest(r *http.Request) domain.SessionMetadata {
	return domain.SessionMetadata{
		UserAgent: r.UserAgent(),
		IPAddress: extractClientIP(r),
	}
}

func extractClientIP(r *http.Request) string {
	// Only trust X-Forwarded-For / X-Real-IP when deployed behind a reverse proxy that sets/sanitizes them.
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		first, _, _ := strings.Cut(xff, ",")
		first = strings.TrimSpace(first)
		if addr, err := netip.ParseAddr(first); err == nil {
			return addr.Unmap().String()
		}
	}
	if realIP := strings.TrimSpace(r.Header.Get("X-Real-IP")); realIP != "" {
		if addr, err := netip.ParseAddr(realIP); err == nil {
			return addr.Unmap().String()
		}
	}
	return r.RemoteAddr
}

func (s *Server) handleListSessions(w http.ResponseWriter, r *http.Request) {
	claims, ok := claimsFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	sessions, err := s.sessions.ListActive(r.Context(), claims.Subject, claims.SessionID)
	if err != nil {
		s.logger.Error("list sessions failed", "error", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	writeJSON(w, http.StatusOK, toSessionsListResponse(sessions))
}

func (s *Server) handleRevokeSession(w http.ResponseWriter, r *http.Request) {
	claims, ok := claimsFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	sessionID := r.PathValue("id")
	if _, err := uuid.Parse(sessionID); err != nil {
		writeError(w, http.StatusNotFound, "session not found")
		return
	}

	if err := s.sessions.Revoke(r.Context(), sessionID, claims.Subject, sessionMetadataFromRequest(r)); err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			writeError(w, http.StatusNotFound, "session not found")
			return
		}
		s.logger.Error("revoke session failed", "error", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"message": "session revoked"})
}

func (s *Server) handleRevokeOtherSessions(w http.ResponseWriter, r *http.Request) {
	claims, ok := claimsFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	count, err := s.sessions.RevokeOthers(r.Context(), claims.Subject, claims.SessionID, sessionMetadataFromRequest(r))
	if err != nil {
		if errors.Is(err, domain.ErrSessionIDMissing) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		s.logger.Error("revoke other sessions failed", "error", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	writeJSON(w, http.StatusOK, revokeOtherSessionsResponse{
		Message:      "other sessions revoked",
		RevokedCount: count,
	})
}

func (s *Server) handleLogoutCurrentSession(w http.ResponseWriter, r *http.Request) {
	claims, ok := claimsFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	if err := s.sessions.LogoutCurrent(r.Context(), claims.Subject, claims.SessionID, sessionMetadataFromRequest(r)); err != nil {
		if errors.Is(err, domain.ErrSessionIDMissing) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		s.logger.Error("logout current session failed", "error", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"message": "logged out"})
}
