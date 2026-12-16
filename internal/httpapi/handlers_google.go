package httpapi

import (
	"crypto/subtle"
	"net/http"

	"github.com/Achiket123/auth-service/internal/auth"
)

const oauthStateCookieName = "oauth_state"

func (s *Server) handleGoogleLogin(w http.ResponseWriter, r *http.Request) {
	if s.google == nil {
		writeError(w, http.StatusNotImplemented, "google oauth is not configured")
		return
	}

	state, err := auth.GenerateRandomToken()
	if err != nil {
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

	http.Redirect(w, r, s.google.AuthCodeURL(state), http.StatusFound)
}

func (s *Server) handleGoogleCallback(w http.ResponseWriter, r *http.Request) {
	if s.google == nil {
		writeError(w, http.StatusNotImplemented, "google oauth is not configured")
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
	if code == "" {
		writeError(w, http.StatusBadRequest, "missing authorization code")
		return
	}

	googleUser, err := s.google.ExchangeAndFetchUser(r.Context(), code)
	if err != nil {
		s.logger.Error("google oauth exchange failed", "error", err)
		writeError(w, http.StatusBadGateway, "failed to authenticate with google")
		return
	}

	email, err := auth.ValidateEmail(googleUser.Email)
	if err != nil {
		writeError(w, http.StatusBadGateway, "google account returned invalid email")
		return
	}

	user, err := s.store.FindOrCreateOAuthUser(r.Context(), email, "google", googleUser.Sub)
	if err != nil {
		s.logger.Error("find or create oauth user failed", "error", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	s.issueSessionResponse(w, r, http.StatusOK, user)
}
