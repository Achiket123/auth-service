package httpapi

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/Achiket123/auth-service/internal/auth"
	"github.com/Achiket123/auth-service/internal/store"
	"github.com/google/uuid"
)

const maxProjectNameLen = 120

type authMethodInfo struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Available   bool   `json:"available"`
}

type authMethodsResponse struct {
	Methods []authMethodInfo `json:"methods"`
}

type projectsListResponse struct {
	Projects []*store.Project `json:"projects"`
}

type createProjectRequest struct {
	Name        string   `json:"name"`
	AuthMethods []string `json:"auth_methods"`
}

type updateProjectRequest struct {
	Name        *string   `json:"name"`
	AuthMethods *[]string `json:"auth_methods"`
}

type transferProjectRequest struct {
	NewOwnerEmail string `json:"new_owner_email"`
}

func (s *Server) handleListAuthMethods(w http.ResponseWriter, _ *http.Request) {
	methods := []authMethodInfo{
		{
			ID:          store.AuthMethodEmailPassword,
			Name:        "Email & Password",
			Description: "Register and sign in with an email address and password.",
			Available:   true,
		},
		{
			ID:          store.AuthMethodGoogleOAuth,
			Name:        "Google OAuth 2.0",
			Description: "Sign in with a verified Google account via OAuth 2.0.",
			Available:   s.google != nil,
		},
	}

	writeJSON(w, http.StatusOK, authMethodsResponse{Methods: methods})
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

	name, err := validateProjectName(req.Name)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	methods, err := validateAuthMethods(req.AuthMethods)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	project, err := s.store.CreateProject(r.Context(), claims.Subject, name, methods)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrOwnerNotFound):
			writeError(w, http.StatusUnauthorized, "unauthorized")
		case errors.Is(err, store.ErrAuthMethodRequired), errors.Is(err, store.ErrInvalidAuthMethod):
			writeError(w, http.StatusBadRequest, err.Error())
		default:
			s.logger.Error("create project failed", "error", err)
			writeError(w, http.StatusInternalServerError, "internal server error")
		}
		return
	}

	writeJSON(w, http.StatusCreated, project)
}

func (s *Server) handleListProjects(w http.ResponseWriter, r *http.Request) {
	claims, ok := claimsFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	projects, err := s.store.ListProjectsByOwner(r.Context(), claims.Subject)
	if err != nil {
		s.logger.Error("list projects failed", "error", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	if projects == nil {
		projects = []*store.Project{}
	}

	writeJSON(w, http.StatusOK, projectsListResponse{Projects: projects})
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

	project, err := s.store.GetProjectByOwner(r.Context(), projectID, claims.Subject)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "project not found")
			return
		}
		s.logger.Error("get project failed", "error", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	writeJSON(w, http.StatusOK, project)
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
	if req.Name == nil && req.AuthMethods == nil {
		writeError(w, http.StatusBadRequest, "at least one of name or auth_methods is required")
		return
	}

	var namePtr *string
	if req.Name != nil {
		name, err := validateProjectName(*req.Name)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		namePtr = &name
	}

	var methods []string
	if req.AuthMethods != nil {
		validated, err := validateAuthMethods(*req.AuthMethods)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		methods = validated
	}

	project, err := s.store.UpdateProject(r.Context(), projectID, claims.Subject, namePtr, methods)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrNotFound):
			writeError(w, http.StatusNotFound, "project not found")
		case errors.Is(err, store.ErrAuthMethodRequired), errors.Is(err, store.ErrInvalidAuthMethod):
			writeError(w, http.StatusBadRequest, err.Error())
		default:
			s.logger.Error("update project failed", "error", err)
			writeError(w, http.StatusInternalServerError, "internal server error")
		}
		return
	}

	writeJSON(w, http.StatusOK, project)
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

	if err := s.store.DeleteProject(r.Context(), projectID, claims.Subject); err != nil {
		if errors.Is(err, store.ErrNotFound) {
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

	newOwnerEmail, err := auth.ValidateEmail(req.NewOwnerEmail)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	project, err := s.store.TransferProject(r.Context(), projectID, claims.Subject, newOwnerEmail)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrNotFound):
			writeError(w, http.StatusNotFound, "project not found")
		case errors.Is(err, store.ErrTargetOwnerNotFound):
			writeError(w, http.StatusNotFound, "target owner not found")
		case errors.Is(err, store.ErrSelfTransfer):
			writeError(w, http.StatusBadRequest, err.Error())
		default:
			s.logger.Error("transfer project failed", "error", err)
			writeError(w, http.StatusInternalServerError, "internal server error")
		}
		return
	}

	writeJSON(w, http.StatusOK, project)
}

func validateProjectName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" {
		return "", errors.New("project name is required")
	}
	if utf8.RuneCountInString(name) > maxProjectNameLen {
		return "", fmt.Errorf("project name must be at most %d characters", maxProjectNameLen)
	}
	return name, nil
}

func validateAuthMethods(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, store.ErrAuthMethodRequired
	}

	seen := make(map[string]struct{}, len(raw))
	methods := make([]string, 0, len(raw))
	for _, entry := range raw {
		method := strings.TrimSpace(entry)
		switch method {
		case store.AuthMethodEmailPassword, store.AuthMethodGoogleOAuth:
		default:
			return nil, fmt.Errorf("%w: %q", store.ErrInvalidAuthMethod, method)
		}
		if _, dup := seen[method]; dup {
			continue
		}
		seen[method] = struct{}{}
		methods = append(methods, method)
	}
	slices.Sort(methods)
	return methods, nil
}
