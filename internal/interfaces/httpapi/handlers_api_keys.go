package httpapi

import (
	"errors"
	"net/http"

	"github.com/Achiket123/auth-service/internal/domain"
	"github.com/google/uuid"
)

func (s *Server) handleCreateAPIKey(w http.ResponseWriter, r *http.Request) {
	claims, ok := claimsFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	projectID := r.PathValue("id")
	if _, err := uuid.Parse(projectID); err != nil {
		writeError(w, http.StatusNotFound, "project not found")
		return
	}

	var req createAPIKeyRequest
	if err := s.decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	created, err := s.apiKeys.Create(r.Context(), projectID, claims.Subject, req.Name, sessionMetadataFromRequest(r))
	if err != nil {
		switch {
		case errors.Is(err, domain.ErrNotFound):
			writeError(w, http.StatusNotFound, "project not found")
		case errors.Is(err, domain.ErrAPIKeyNameRequired),
			errors.Is(err, domain.ErrAPIKeyNameTooLong):
			writeError(w, http.StatusBadRequest, err.Error())
		default:
			s.logger.Error("create api key failed", "error", err)
			writeError(w, http.StatusInternalServerError, "internal server error")
		}
		return
	}

	writeJSON(w, http.StatusCreated, toCreateAPIKeyResponse(created))
}

func (s *Server) handleListAPIKeys(w http.ResponseWriter, r *http.Request) {
	claims, ok := claimsFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	projectID := r.PathValue("id")
	if _, err := uuid.Parse(projectID); err != nil {
		writeError(w, http.StatusNotFound, "project not found")
		return
	}

	keys, err := s.apiKeys.ListByProjectOwner(r.Context(), projectID, claims.Subject)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			writeError(w, http.StatusNotFound, "project not found")
			return
		}
		s.logger.Error("list api keys failed", "error", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	writeJSON(w, http.StatusOK, toAPIKeysListResponse(keys))
}

func (s *Server) handleRevokeAPIKey(w http.ResponseWriter, r *http.Request) {
	claims, ok := claimsFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	projectID := r.PathValue("id")
	if _, err := uuid.Parse(projectID); err != nil {
		writeError(w, http.StatusNotFound, "project not found")
		return
	}

	keyID := r.PathValue("keyId")
	if _, err := uuid.Parse(keyID); err != nil {
		writeError(w, http.StatusNotFound, "api key not found")
		return
	}

	key, err := s.apiKeys.Revoke(r.Context(), projectID, keyID, claims.Subject, sessionMetadataFromRequest(r))
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			writeError(w, http.StatusNotFound, "api key not found")
			return
		}
		s.logger.Error("revoke api key failed", "error", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	writeJSON(w, http.StatusOK, toAPIKeyResponse(key))
}
