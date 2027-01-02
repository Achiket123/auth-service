package httpapi

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/Achiket123/auth-service/internal/domain"
)

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()

	if err := s.health.Ping(ctx); err != nil {
		s.logger.Error("healthz database ping failed", "error", err)
		writeError(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	var req credentialsRequest
	if err := s.decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	res, err := s.auth.Register(r.Context(), req.Email, req.Password, sessionMetadataFromRequest(r))
	if err != nil {
		switch {
		case errors.Is(err, domain.ErrInvalidEmail), errors.Is(err, domain.ErrWeakPassword):
			writeError(w, http.StatusBadRequest, err.Error())
		case errors.Is(err, domain.ErrDuplicateEmail):
			writeError(w, http.StatusConflict, "email already registered")
		default:
			s.logger.Error("register failed", "error", err)
			writeError(w, http.StatusInternalServerError, "internal server error")
		}
		return
	}

	writeJSON(w, http.StatusCreated, toAuthResponse(res))
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req credentialsRequest
	if err := s.decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	lockoutKey := loginLockoutKey(r, req.Email)
	if locked, retryAfter := s.rateLimiter.loginLocked(lockoutKey); locked {
		writeTooManyRequests(w, retryAfter, "too many login attempts, please try again later")
		return
	}

	res, err := s.auth.Login(r.Context(), req.Email, req.Password, sessionMetadataFromRequest(r))
	if err != nil {
		switch {
		case errors.Is(err, domain.ErrEmailAndPasswordRequired):
			writeError(w, http.StatusBadRequest, err.Error())
		case errors.Is(err, domain.ErrInvalidCredentials):
			s.rateLimiter.recordLoginFailure(lockoutKey)
			writeError(w, http.StatusUnauthorized, err.Error())
		default:
			s.logger.Error("login failed", "error", err)
			writeError(w, http.StatusInternalServerError, "internal server error")
		}
		return
	}

	if !res.MFARequired {
		s.rateLimiter.recordLoginSuccess(lockoutKey)
	}
	writeJSON(w, http.StatusOK, toAuthResponse(res))
}

func (s *Server) handleRefresh(w http.ResponseWriter, r *http.Request) {
	var req refreshTokenRequest
	if err := s.decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	res, err := s.auth.Refresh(r.Context(), req.RefreshToken, sessionMetadataFromRequest(r))
	if err != nil {
		switch {
		case errors.Is(err, domain.ErrRefreshTokenRequired):
			writeError(w, http.StatusBadRequest, err.Error())
		case errors.Is(err, domain.ErrTokenReused):
			writeError(w, http.StatusUnauthorized, "refresh token reuse detected; session revoked")
		case errors.Is(err, domain.ErrNotFound), errors.Is(err, domain.ErrTokenExpired):
			writeError(w, http.StatusUnauthorized, "invalid or expired refresh token")
		default:
			s.logger.Error("refresh token failed", "error", err)
			writeError(w, http.StatusInternalServerError, "internal server error")
		}
		return
	}

	writeJSON(w, http.StatusOK, toAuthResponse(res))
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	var req refreshTokenRequest
	if err := s.decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if err := s.auth.Logout(r.Context(), req.RefreshToken, sessionMetadataFromRequest(r)); err != nil {
		if errors.Is(err, domain.ErrRefreshTokenRequired) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		s.logger.Error("revoke refresh token failed", "error", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"message": "logged out"})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	claims, ok := claimsFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	user, err := s.auth.CurrentUser(r.Context(), claims.Subject)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		s.logger.Error("get current user failed", "error", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	writeJSON(w, http.StatusOK, toUserResponse(user))
}
