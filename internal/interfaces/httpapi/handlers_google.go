package httpapi

import (
	"crypto/subtle"
	"errors"
	"net/http"

	"github.com/Achiket123/auth-service/internal/domain"
)

const oauthStateCookieName = "oauth_state"

func (s *Server) handleGoogleLogin(w http.ResponseWriter, r *http.Request) {
	state, redirectURL, err := s.auth.BeginGoogleLogin()
	if err != nil {
		if errors.Is(err, domain.ErrGoogleOAuthDisabled) {
			writeError(w, http.StatusNotImplemented, err.Error())
			return
		}
		s.logger.Error("generate oauth state failed", "error", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     oauthStateCookieName,
		Value:    state,
		Path:     "/auth/google",
		MaxAge:   600,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https",
	})

	http.Redirect(w, r, redirectURL, http.StatusFound)
}

func (s *Server) handleGoogleCallback(w http.ResponseWriter, r *http.Request) {
	if !s.auth.GoogleEnabled() {
		writeError(w, http.StatusNotImplemented, domain.ErrGoogleOAuthDisabled.Error())
		return
	}

	if errParam := r.URL.Query().Get("error"); errParam != "" {
		writeError(w, http.StatusBadRequest, "google authentication failed: "+errParam)
		return
	}

	stateCookie, err := r.Cookie(oauthStateCookieName)
	http.SetCookie(w, &http.Cookie{
		Name:     oauthStateCookieName,
		Value:    "",
		Path:     "/auth/google",
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
	queryState := r.URL.Query().Get("state")
	if err != nil || stateCookie.Value == "" || queryState == "" ||
		subtle.ConstantTimeCompare([]byte(stateCookie.Value), []byte(queryState)) != 1 {
		writeError(w, http.StatusBadRequest, "invalid oauth state")
		return
	}

	code := r.URL.Query().Get("code")
	res, err := s.auth.CompleteGoogleLogin(r.Context(), code, sessionMetadataFromRequest(r))
	if err != nil {
		switch {
		case errors.Is(err, domain.ErrGoogleOAuthDisabled):
			writeError(w, http.StatusNotImplemented, domain.ErrGoogleOAuthDisabled.Error())
		case errors.Is(err, domain.ErrMissingAuthCode):
			writeError(w, http.StatusBadRequest, domain.ErrMissingAuthCode.Error())
		case errors.Is(err, domain.ErrGoogleOAuthFailed):
			s.logger.Error("google oauth exchange failed", "error", err)
			writeError(w, http.StatusBadGateway, domain.ErrGoogleOAuthFailed.Error())
		case errors.Is(err, domain.ErrGoogleInvalidEmail):
			writeError(w, http.StatusBadGateway, domain.ErrGoogleInvalidEmail.Error())
		default:
			s.logger.Error("complete google login failed", "error", err)
			writeError(w, http.StatusInternalServerError, "internal server error")
		}
		return
	}

	writeJSON(w, http.StatusOK, toAuthResponse(res))
}
