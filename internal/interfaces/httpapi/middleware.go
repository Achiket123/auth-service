package httpapi

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/Achiket123/auth-service/internal/application"
	"github.com/Achiket123/auth-service/internal/domain"
)

type contextKey string

const (
	claimsContextKey  contextKey = "access_claims"
	projectContextKey contextKey = "api_key_project"
	apiKeyContextKey  contextKey = "api_key"
)

const apiKeyHeader = "X-API-Key"

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func (s *Server) loggingMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		s.logger.Info("http request",
			"method", r.Method,
			"path", r.URL.Path,
			"status", rec.status,
			"duration_ms", time.Since(start).Milliseconds(),
		)
	})
}

func (s *Server) requireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHeader := r.Header.Get("Authorization")
		if authHeader == "" {
			writeError(w, http.StatusUnauthorized, "missing authorization header")
			return
		}

		scheme, token, found := strings.Cut(authHeader, " ")
		if !found || !strings.EqualFold(scheme, "Bearer") || strings.TrimSpace(token) == "" {
			writeError(w, http.StatusUnauthorized, "invalid authorization header")
			return
		}

		claims, err := s.auth.VerifyAccessToken(strings.TrimSpace(token))
		if err != nil {
			writeError(w, http.StatusUnauthorized, "invalid or expired access token")
			return
		}

		ctx := context.WithValue(r.Context(), claimsContextKey, claims)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func claimsFromContext(ctx context.Context) (*application.AccessClaims, bool) {
	claims, ok := ctx.Value(claimsContextKey).(*application.AccessClaims)
	return claims, ok && claims != nil
}

// RequireAPIKey authenticates the X-API-Key header, rejects missing, invalid, or
// revoked keys with 401, and attaches the resolved project and API key metadata to
// the request context.
func (s *Server) RequireAPIKey(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawKey := strings.TrimSpace(r.Header.Get(apiKeyHeader))
		if rawKey == "" {
			writeError(w, http.StatusUnauthorized, "missing api key")
			return
		}

		resolved, err := s.apiKeys.Authenticate(r.Context(), rawKey)
		if err != nil {
			switch {
			case errors.Is(err, domain.ErrAPIKeyRevoked):
				writeError(w, http.StatusUnauthorized, "api key revoked")
			case errors.Is(err, domain.ErrInvalidAPIKey):
				writeError(w, http.StatusUnauthorized, "invalid api key")
			default:
				s.logger.Error("authenticate api key failed", "error", err)
				writeError(w, http.StatusInternalServerError, "internal server error")
			}
			return
		}

		ctx := context.WithValue(r.Context(), projectContextKey, resolved.Project)
		ctx = context.WithValue(ctx, apiKeyContextKey, resolved.Key)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// ProjectFromContext returns the project resolved by RequireAPIKey, if present.
func ProjectFromContext(ctx context.Context) (*domain.Project, bool) {
	project, ok := ctx.Value(projectContextKey).(*domain.Project)
	return project, ok && project != nil
}

// APIKeyFromContext returns the API key metadata resolved by RequireAPIKey, if present.
func APIKeyFromContext(ctx context.Context) (*domain.APIKey, bool) {
	key, ok := ctx.Value(apiKeyContextKey).(*domain.APIKey)
	return key, ok && key != nil
}
