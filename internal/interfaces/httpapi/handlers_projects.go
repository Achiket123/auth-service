package httpapi

import (
	"errors"
	"net/http"

	"github.com/Achiket123/auth-service/internal/domain"
	"github.com/google/uuid"
)

func (s *Server) handleListAuthMethods(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, toAuthMethodsResponse(s.auth.ListAuthMethods()))
}

func (s *Server) handleCreateProject(w http.ResponseWriter, r *http.Request) {
	claims, ok := claimsFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	var req createProjectRequest
	if err := s.decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	project, err := s.projects.Create(r.Context(), claims.Subject, req.Name, req.AuthMethods)
	if err != nil {
		switch {
		case errors.Is(err, domain.ErrOwnerNotFound):
			writeError(w, http.StatusUnauthorized, "unauthorized")
		case errors.Is(err, domain.ErrProjectNameRequired),
			errors.Is(err, domain.ErrProjectNameTooLong),
			errors.Is(err, domain.ErrAuthMethodRequired),
			errors.Is(err, domain.ErrInvalidAuthMethod):
			writeError(w, http.StatusBadRequest, err.Error())
		default:
			s.logger.Error("create project failed", "error", err)
			writeError(w, http.StatusInternalServerError, "internal server error")
		}
		return
	}

	writeJSON(w, http.StatusCreated, toProjectResponse(project))
}

func (s *Server) handleListProjects(w http.ResponseWriter, r *http.Request) {
	claims, ok := claimsFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	projects, err := s.projects.ListByOwner(r.Context(), claims.Subject)
	if err != nil {
		s.logger.Error("list projects failed", "error", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	writeJSON(w, http.StatusOK, toProjectsListResponse(projects))
}

func (s *Server) handleGetProject(w http.ResponseWriter, r *http.Request) {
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

	project, err := s.projects.GetByOwner(r.Context(), projectID, claims.Subject)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			writeError(w, http.StatusNotFound, "project not found")
			return
		}
		s.logger.Error("get project failed", "error", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	writeJSON(w, http.StatusOK, toProjectResponse(project))
}

func (s *Server) handleUpdateProject(w http.ResponseWriter, r *http.Request) {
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

	var req updateProjectRequest
	if err := s.decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	project, err := s.projects.Update(r.Context(), projectID, claims.Subject, req.Name, req.AuthMethods)
	if err != nil {
		switch {
		case errors.Is(err, domain.ErrNotFound):
			writeError(w, http.StatusNotFound, "project not found")
		case errors.Is(err, domain.ErrProjectUpdateRequired),
			errors.Is(err, domain.ErrProjectNameRequired),
			errors.Is(err, domain.ErrProjectNameTooLong),
			errors.Is(err, domain.ErrAuthMethodRequired),
			errors.Is(err, domain.ErrInvalidAuthMethod):
			writeError(w, http.StatusBadRequest, err.Error())
		default:
			s.logger.Error("update project failed", "error", err)
			writeError(w, http.StatusInternalServerError, "internal server error")
		}
		return
	}

	writeJSON(w, http.StatusOK, toProjectResponse(project))
}

func (s *Server) handleDeleteProject(w http.ResponseWriter, r *http.Request) {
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

	if err := s.projects.Delete(r.Context(), projectID, claims.Subject); err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			writeError(w, http.StatusNotFound, "project not found")
			return
		}
		s.logger.Error("delete project failed", "error", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleTransferProject(w http.ResponseWriter, r *http.Request) {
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

	var req transferProjectRequest
	if err := s.decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	project, err := s.projects.Transfer(r.Context(), projectID, claims.Subject, req.NewOwnerEmail)
	if err != nil {
		switch {
		case errors.Is(err, domain.ErrInvalidEmail):
			writeError(w, http.StatusBadRequest, err.Error())
		case errors.Is(err, domain.ErrNotFound):
			writeError(w, http.StatusNotFound, "project not found")
		case errors.Is(err, domain.ErrTargetOwnerNotFound):
			writeError(w, http.StatusNotFound, "target owner not found")
		case errors.Is(err, domain.ErrSelfTransfer):
			writeError(w, http.StatusBadRequest, err.Error())
		default:
			s.logger.Error("transfer project failed", "error", err)
			writeError(w, http.StatusInternalServerError, "internal server error")
		}
		return
	}

	writeJSON(w, http.StatusOK, toProjectResponse(project))
}
