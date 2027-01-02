package httpapi

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"

	"github.com/Achiket123/auth-service/internal/application"
)

const maxRequestBodyBytes = 1 << 20 // 1 MiB

// Server wires HTTP routes to application use cases and health checks.
type Server struct {
	auth        *application.AuthService
	projects    *application.ProjectService
	apiKeys     *application.APIKeyService
	sessions    *application.SessionService
	audit       *application.AuditService
	health      application.HealthChecker
	logger      *slog.Logger
	mux         *http.ServeMux
	rateLimiter *rateLimiter
}

// NewServer constructs an HTTP server with all routes registered.
func NewServer(
	authSvc *application.AuthService,
	projectSvc *application.ProjectService,
	apiKeySvc *application.APIKeyService,
	sessionSvc *application.SessionService,
	auditSvc *application.AuditService,
	health application.HealthChecker,
	logger *slog.Logger,
	opts ...ServerOption,
) *Server {
	s := &Server{
		auth:        authSvc,
		projects:    projectSvc,
		apiKeys:     apiKeySvc,
		sessions:    sessionSvc,
		audit:       auditSvc,
		health:      health,
		logger:      logger,
		mux:         http.NewServeMux(),
		rateLimiter: newRateLimiter(DefaultRateLimitConfig()),
	}
	for _, opt := range opts {
		opt(s)
	}
	s.registerRoutes()
	return s
}

// Handler returns the root HTTP handler wrapped with common middleware.
func (s *Server) Handler() http.Handler {
	return s.loggingMiddleware(s.mux)
}

func (s *Server) registerRoutes() {
	s.mux.HandleFunc("GET /healthz", s.handleHealthz)
	s.mux.Handle("POST /auth/register", s.rateLimitAuth(http.HandlerFunc(s.handleRegister)))
	s.mux.Handle("POST /auth/login", s.rateLimitAuth(http.HandlerFunc(s.handleLogin)))
	s.mux.Handle("POST /auth/login/mfa", s.rateLimitAuth(http.HandlerFunc(s.handleMFALogin)))
	s.mux.Handle("GET /auth/mfa", s.requireAuth(http.HandlerFunc(s.handleMFAStatus)))
	s.mux.Handle("POST /auth/mfa/totp/enroll", s.rateLimitAuth(s.requireAuth(http.HandlerFunc(s.handleStartTOTPEnrollment))))
	s.mux.Handle("POST /auth/mfa/totp/confirm", s.rateLimitAuth(s.requireAuth(http.HandlerFunc(s.handleConfirmTOTPEnrollment))))
	s.mux.Handle("POST /auth/mfa/disable", s.rateLimitAuth(s.requireAuth(http.HandlerFunc(s.handleDisableMFA))))
	s.mux.HandleFunc("POST /auth/refresh", s.handleRefresh)
	s.mux.HandleFunc("POST /auth/logout", s.handleLogout)
	s.mux.Handle("POST /auth/verify-email", s.rateLimitAuth(http.HandlerFunc(s.handleVerifyEmail)))
	s.mux.Handle("POST /auth/resend-verification", s.rateLimitAuth(http.HandlerFunc(s.handleResendVerification)))
	s.mux.Handle("POST /auth/forgot-password", s.rateLimitAuth(http.HandlerFunc(s.handleForgotPassword)))
	s.mux.Handle("POST /auth/reset-password", s.rateLimitAuth(http.HandlerFunc(s.handleResetPassword)))
	s.mux.HandleFunc("GET /auth/google", s.handleGoogleLogin)
	s.mux.HandleFunc("GET /auth/google/callback", s.handleGoogleCallback)
	s.mux.HandleFunc("GET /auth/methods", s.handleListAuthMethods)
	s.mux.Handle("GET /me", s.requireAuth(http.HandlerFunc(s.handleMe)))
	s.mux.Handle("GET /sessions", s.requireAuth(http.HandlerFunc(s.handleListSessions)))
	s.mux.Handle("GET /audit-log", s.requireAuth(http.HandlerFunc(s.handleListAuditLog)))
	s.mux.Handle("POST /sessions/revoke-others", s.requireAuth(http.HandlerFunc(s.handleRevokeOtherSessions)))
	s.mux.Handle("POST /sessions/current/logout", s.requireAuth(http.HandlerFunc(s.handleLogoutCurrentSession)))
	s.mux.Handle("POST /sessions/{id}/revoke", s.requireAuth(http.HandlerFunc(s.handleRevokeSession)))
	s.mux.Handle("POST /projects", s.requireAuth(http.HandlerFunc(s.handleCreateProject)))
	s.mux.Handle("GET /projects", s.requireAuth(http.HandlerFunc(s.handleListProjects)))
	s.mux.Handle("GET /projects/{id}", s.requireAuth(http.HandlerFunc(s.handleGetProject)))
	s.mux.Handle("PATCH /projects/{id}", s.requireAuth(http.HandlerFunc(s.handleUpdateProject)))
	s.mux.Handle("DELETE /projects/{id}", s.requireAuth(http.HandlerFunc(s.handleDeleteProject)))
	s.mux.Handle("POST /projects/{id}/transfer", s.requireAuth(http.HandlerFunc(s.handleTransferProject)))
	s.mux.Handle("POST /projects/{id}/api-keys", s.requireAuth(http.HandlerFunc(s.handleCreateAPIKey)))
	s.mux.Handle("GET /projects/{id}/api-keys", s.requireAuth(http.HandlerFunc(s.handleListAPIKeys)))
	s.mux.Handle("POST /projects/{id}/api-keys/{keyId}/revoke", s.requireAuth(http.HandlerFunc(s.handleRevokeAPIKey)))
}

func (s *Server) decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()

	if err := dec.Decode(dst); err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			return errors.New("request body too large")
		}
		if errors.Is(err, io.EOF) {
			return errors.New("request body is required")
		}
		return errors.New("invalid JSON payload")
	}

	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("request body must contain a single JSON object")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
