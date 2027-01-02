package httpapi

import (
	"errors"
	"net/http"

	"github.com/Achiket123/auth-service/internal/domain"
)

func (s *Server) handleMFAStatus(w http.ResponseWriter, r *http.Request) {
	claims, ok := claimsFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	status, err := s.auth.MFAStatus(r.Context(), claims.Subject)
	if err != nil {
		s.writeMFAError(w, err, "mfa status failed")
		return
	}
	writeJSON(w, http.StatusOK, mfaStatusResponse{
		Enabled:           status.Enabled,
		PendingEnrollment: status.PendingEnrollment,
		RecoveryCodesLeft: status.RecoveryCodesLeft,
	})
}

func (s *Server) handleStartTOTPEnrollment(w http.ResponseWriter, r *http.Request) {
	claims, ok := claimsFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	enrollment, err := s.auth.StartTOTPEnrollment(r.Context(), claims.Subject)
	if err != nil {
		s.writeMFAError(w, err, "start mfa enrollment failed")
		return
	}
	writeJSON(w, http.StatusOK, mfaEnrollmentResponse{
		Secret:     enrollment.Secret,
		OTPAuthURL: enrollment.OTPAuthURL,
	})
}

func (s *Server) handleConfirmTOTPEnrollment(w http.ResponseWriter, r *http.Request) {
	claims, ok := claimsFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	var req mfaCodeRequest
	if err := s.decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	codes, err := s.auth.ConfirmTOTPEnrollment(r.Context(), claims.Subject, req.Code, sessionMetadataFromRequest(r))
	if err != nil {
		s.writeMFAError(w, err, "confirm mfa enrollment failed")
		return
	}
	writeJSON(w, http.StatusOK, mfaConfirmResponse{Enabled: true, RecoveryCodes: codes})
}

func (s *Server) handleDisableMFA(w http.ResponseWriter, r *http.Request) {
	claims, ok := claimsFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	var req mfaDisableRequest
	if err := s.decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.auth.DisableMFA(r.Context(), claims.Subject, req.Password, req.Code, sessionMetadataFromRequest(r)); err != nil {
		s.writeMFAError(w, err, "disable mfa failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"message": "mfa disabled"})
}

// handleMFALogin completes a login held at the MFA challenge step.
func (s *Server) handleMFALogin(w http.ResponseWriter, r *http.Request) {
	var req mfaLoginRequest
	if err := s.decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	lockoutKey := loginLockoutKey(r, "mfa:"+req.ChallengeToken)
	if locked, retryAfter := s.rateLimiter.loginLocked(lockoutKey); locked {
		writeTooManyRequests(w, retryAfter, "too many login attempts, please try again later")
		return
	}
	res, err := s.auth.CompleteMFALogin(r.Context(), req.ChallengeToken, req.Code, sessionMetadataFromRequest(r))
	if err != nil {
		switch {
		case errors.Is(err, domain.ErrMFACodeRequired):
			writeError(w, http.StatusBadRequest, err.Error())
		case errors.Is(err, domain.ErrInvalidMFACode):
			s.rateLimiter.recordLoginFailure(lockoutKey)
			writeError(w, http.StatusUnauthorized, err.Error())
		default:
			s.writeMFAError(w, err, "mfa login failed")
		}
		return
	}
	s.rateLimiter.recordLoginSuccess(lockoutKey)
	if res.User != nil {
		s.rateLimiter.recordLoginSuccess(loginLockoutKey(r, res.User.Email))
	}
	writeJSON(w, http.StatusOK, toAuthResponse(res))
}

func (s *Server) writeMFAError(w http.ResponseWriter, err error, logMsg string) {
	switch {
	case errors.Is(err, domain.ErrMFACodeRequired):
		writeError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, domain.ErrInvalidMFACode), errors.Is(err, domain.ErrInvalidCredentials):
		writeError(w, http.StatusUnauthorized, err.Error())
	case errors.Is(err, domain.ErrMFAAlreadyEnabled):
		writeError(w, http.StatusConflict, err.Error())
	case errors.Is(err, domain.ErrMFANotEnabled), errors.Is(err, domain.ErrMFANoPendingEnrollment):
		writeError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, domain.ErrMFANotConfigured):
		writeError(w, http.StatusNotImplemented, err.Error())
	case errors.Is(err, domain.ErrNotFound):
		writeError(w, http.StatusUnauthorized, "unauthorized")
	default:
		s.logger.Error(logMsg, "error", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
	}
}
