package httpapi

import (
	"errors"
	"net/http"

	"github.com/Achiket123/auth-service/internal/domain"
)

const (
	resendVerificationGenericMessage = "if the account exists and is unverified, a verification email has been sent"
	forgotPasswordGenericMessage     = "if the account exists, a password reset email has been sent"
)

func (s *Server) handleVerifyEmail(w http.ResponseWriter, r *http.Request) {
	var req tokenRequest
	if err := s.decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	user, err := s.auth.VerifyEmail(r.Context(), req.Token, sessionMetadataFromRequest(r))
	if err != nil {
		switch {
		case errors.Is(err, domain.ErrTokenRequired), errors.Is(err, domain.ErrInvalidOrExpiredToken):
			writeError(w, http.StatusBadRequest, err.Error())
		default:
			s.logger.Error("verify email failed", "error", err)
			writeError(w, http.StatusInternalServerError, "internal server error")
		}
		return
	}

	writeJSON(w, http.StatusOK, verifyEmailResponse{
		Message: "email verified",
		User:    toUserResponse(user),
	})
}

func (s *Server) handleResendVerification(w http.ResponseWriter, r *http.Request) {
	var req emailRequest
	if err := s.decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if err := s.auth.ResendVerification(r.Context(), req.Email, sessionMetadataFromRequest(r)); err != nil {
		if errors.Is(err, domain.ErrInvalidEmail) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		s.logger.Error("resend verification failed", "error", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"message": resendVerificationGenericMessage})
}

func (s *Server) handleForgotPassword(w http.ResponseWriter, r *http.Request) {
	var req emailRequest
	if err := s.decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if err := s.auth.ForgotPassword(r.Context(), req.Email, sessionMetadataFromRequest(r)); err != nil {
		if errors.Is(err, domain.ErrInvalidEmail) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		s.logger.Error("forgot password failed", "error", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"message": forgotPasswordGenericMessage})
}

func (s *Server) handleResetPassword(w http.ResponseWriter, r *http.Request) {
	var req resetPasswordRequest
	if err := s.decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if err := s.auth.ResetPassword(r.Context(), req.Token, req.Password, sessionMetadataFromRequest(r)); err != nil {
		switch {
		case errors.Is(err, domain.ErrTokenRequired),
			errors.Is(err, domain.ErrWeakPassword),
			errors.Is(err, domain.ErrInvalidOrExpiredToken):
			writeError(w, http.StatusBadRequest, err.Error())
		default:
			s.logger.Error("reset password failed", "error", err)
			writeError(w, http.StatusInternalServerError, "internal server error")
		}
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"message": "password reset successfully"})
}
