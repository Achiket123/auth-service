package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/Achiket123/auth-service/internal/domain"
)

func sha256Hex(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func TestEmailVerificationFlowAndTokenRules(t *testing.T) {
	srv, st, mail := newTestServerWithEmailAuth(nil)
	h := srv.Handler()

	// Register issues a hashed verification token (~24h TTL) and emails it.
	regRec := doJSONRequest(t, h, http.MethodPost, "/auth/register", map[string]string{
		"email":    "alice@example.com",
		"password": "password123",
	}, "")
	if regRec.Code != http.StatusCreated {
		t.Fatalf("register status = %d, body = %s", regRec.Code, regRec.Body.String())
	}
	var regResp authResponse
	if err := json.Unmarshal(regRec.Body.Bytes(), &regResp); err != nil {
		t.Fatalf("decode register response: %v", err)
	}
	if regResp.User.EmailVerifiedAt != nil {
		t.Fatalf("expected newly registered user email_verified_at to be nil, got %v", regResp.User.EmailVerifiedAt)
	}

	msgs := mail.messages()
	if len(msgs) != 1 || msgs[0].Kind != domain.TokenTypeEmailVerification || msgs[0].To != "alice@example.com" {
		t.Fatalf("unexpected sent emails after register: %+v", msgs)
	}
	firstToken := msgs[0].Token
	firstHash := sha256Hex(firstToken)

	st.mu.Lock()
	if _, rawStored := st.authTokens[firstToken]; rawStored {
		st.mu.Unlock()
		t.Fatal("raw verification token must not be stored")
	}
	storedTok, ok := st.authTokens[firstHash]
	if !ok {
		st.mu.Unlock()
		t.Fatal("expected hashed verification token in store")
	}
	ttl := time.Until(storedTok.ExpiresAt)
	st.mu.Unlock()
	if ttl < 23*time.Hour+55*time.Minute || ttl > 24*time.Hour+1*time.Minute {
		t.Fatalf("verification token TTL = %s, want ~24h", ttl)
	}

	// Resend invalidates previous unused verification token and sends a new one.
	resendRec := doJSONRequest(t, h, http.MethodPost, "/auth/resend-verification", map[string]string{
		"email": "alice@example.com",
	}, "")
	if resendRec.Code != http.StatusOK {
		t.Fatalf("resend status = %d, body = %s", resendRec.Code, resendRec.Body.String())
	}
	msgs = mail.messages()
	if len(msgs) != 2 {
		t.Fatalf("expected 2 emails after resend, got %d", len(msgs))
	}
	secondToken := msgs[1].Token

	// Old invalidated token fails.
	oldTokRec := doJSONRequest(t, h, http.MethodPost, "/auth/verify-email", map[string]string{
		"token": firstToken,
	}, "")
	if oldTokRec.Code != http.StatusBadRequest {
		t.Fatalf("invalidated token verify status = %d, want 400", oldTokRec.Code)
	}

	// Empty token fails with 400.
	emptyRec := doJSONRequest(t, h, http.MethodPost, "/auth/verify-email", map[string]string{
		"token": "   ",
	}, "")
	if emptyRec.Code != http.StatusBadRequest {
		t.Fatalf("empty token verify status = %d, want 400", emptyRec.Code)
	}

	// New valid token verifies the user.
	verifyRec := doJSONRequest(t, h, http.MethodPost, "/auth/verify-email", map[string]string{
		"token": secondToken,
	}, "")
	if verifyRec.Code != http.StatusOK {
		t.Fatalf("verify status = %d, body = %s", verifyRec.Code, verifyRec.Body.String())
	}
	var verifyResp verifyEmailResponse
	if err := json.Unmarshal(verifyRec.Body.Bytes(), &verifyResp); err != nil {
		t.Fatalf("decode verify response: %v", err)
	}
	if verifyResp.User == nil || verifyResp.User.EmailVerifiedAt == nil {
		t.Fatalf("expected verified user with email_verified_at set, got %+v", verifyResp.User)
	}

	// /me reflects email_verified_at.
	meRec := doJSONRequest(t, h, http.MethodGet, "/me", nil, regResp.AccessToken)
	if meRec.Code != http.StatusOK {
		t.Fatalf("GET /me status = %d, body = %s", meRec.Code, meRec.Body.String())
	}
	var meResp userResponse
	if err := json.Unmarshal(meRec.Body.Bytes(), &meResp); err != nil {
		t.Fatalf("decode /me response: %v", err)
	}
	if meResp.EmailVerifiedAt == nil {
		t.Fatal("expected /me to include non-nil email_verified_at")
	}

	// Reusing the same verification token fails (single-use).
	reuseRec := doJSONRequest(t, h, http.MethodPost, "/auth/verify-email", map[string]string{
		"token": secondToken,
	}, "")
	if reuseRec.Code != http.StatusBadRequest {
		t.Fatalf("reused verification token status = %d, want 400", reuseRec.Code)
	}

	// Anti-enumeration: unknown and already-verified emails return identical status and body
	// without sending any email.
	msgsBefore := len(mail.messages())
	alreadyVerifiedRec := doJSONRequest(t, h, http.MethodPost, "/auth/resend-verification", map[string]string{
		"email": "alice@example.com",
	}, "")
	unknownRec := doJSONRequest(t, h, http.MethodPost, "/auth/resend-verification", map[string]string{
		"email": "nobody@example.com",
	}, "")
	if alreadyVerifiedRec.Code != resendRec.Code || unknownRec.Code != resendRec.Code {
		t.Fatalf("resend status mismatch: unverified=%d verified=%d unknown=%d",
			resendRec.Code, alreadyVerifiedRec.Code, unknownRec.Code)
	}
	if alreadyVerifiedRec.Body.String() != resendRec.Body.String() || unknownRec.Body.String() != resendRec.Body.String() {
		t.Fatalf("resend body mismatch:\nunverified=%s\nverified=%s\nunknown=%s",
			resendRec.Body.String(), alreadyVerifiedRec.Body.String(), unknownRec.Body.String())
	}
	if len(mail.messages()) != msgsBefore {
		t.Fatalf("expected no emails sent for already-verified or unknown accounts")
	}
}

func TestEmailVerificationExpiry(t *testing.T) {
	srv, st, mail := newTestServerWithEmailAuth(nil)
	h := srv.Handler()

	regRec := doJSONRequest(t, h, http.MethodPost, "/auth/register", map[string]string{
		"email":    "bob@example.com",
		"password": "password123",
	}, "")
	if regRec.Code != http.StatusCreated {
		t.Fatalf("register status = %d, body = %s", regRec.Code, regRec.Body.String())
	}

	token := mail.messages()[0].Token
	hash := sha256Hex(token)

	// Force token expiry into the past.
	st.mu.Lock()
	st.authTokens[hash].ExpiresAt = time.Now().UTC().Add(-time.Minute)
	st.mu.Unlock()

	rec := doJSONRequest(t, h, http.MethodPost, "/auth/verify-email", map[string]string{
		"token": token,
	}, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expired verification token status = %d, want 400", rec.Code)
	}

	user, err := st.GetUserByEmail(context.Background(), "bob@example.com")
	if err != nil {
		t.Fatalf("GetUserByEmail: %v", err)
	}
	if user.EmailVerifiedAt != nil {
		t.Fatal("expired token must not verify email")
	}
}

func TestPasswordResetFlowAntiEnumerationAndRefreshRevocation(t *testing.T) {
	srv, st, mail := newTestServerWithEmailAuth(nil)
	h := srv.Handler()

	// Register Alice and Bob (so we can verify Bob's refresh token stays valid).
	aliceReg := doJSONRequest(t, h, http.MethodPost, "/auth/register", map[string]string{
		"email":    "alice@example.com",
		"password": "old-password-1",
	}, "")
	if aliceReg.Code != http.StatusCreated {
		t.Fatalf("alice register status = %d, body = %s", aliceReg.Code, aliceReg.Body.String())
	}
	var aliceSession1 authResponse
	if err := json.Unmarshal(aliceReg.Body.Bytes(), &aliceSession1); err != nil {
		t.Fatalf("decode alice session 1: %v", err)
	}
	aliceVerifyToken := mail.messages()[0].Token

	// Second session (separate refresh token family) for Alice.
	aliceLogin := doJSONRequest(t, h, http.MethodPost, "/auth/login", map[string]string{
		"email":    "alice@example.com",
		"password": "old-password-1",
	}, "")
	if aliceLogin.Code != http.StatusOK {
		t.Fatalf("alice login status = %d, body = %s", aliceLogin.Code, aliceLogin.Body.String())
	}
	var aliceSession2 authResponse
	if err := json.Unmarshal(aliceLogin.Body.Bytes(), &aliceSession2); err != nil {
		t.Fatalf("decode alice session 2: %v", err)
	}

	bobReg := doJSONRequest(t, h, http.MethodPost, "/auth/register", map[string]string{
		"email":    "bob@example.com",
		"password": "bob-password-1",
	}, "")
	if bobReg.Code != http.StatusCreated {
		t.Fatalf("bob register status = %d, body = %s", bobReg.Code, bobReg.Body.String())
	}
	var bobSession authResponse
	if err := json.Unmarshal(bobReg.Body.Bytes(), &bobSession); err != nil {
		t.Fatalf("decode bob session: %v", err)
	}

	// Create an OAuth-only user for anti-enumeration check.
	if _, err := st.FindOrCreateOAuthUser(context.Background(), "oauth@example.com", "google", "sub-1"); err != nil {
		t.Fatalf("create oauth user: %v", err)
	}

	// Anti-enumeration across existing local, unknown, and OAuth-only emails.
	msgsBefore := len(mail.messages())
	existingRec := doJSONRequest(t, h, http.MethodPost, "/auth/forgot-password", map[string]string{
		"email": "alice@example.com",
	}, "")
	unknownRec := doJSONRequest(t, h, http.MethodPost, "/auth/forgot-password", map[string]string{
		"email": "missing@example.com",
	}, "")
	oauthRec := doJSONRequest(t, h, http.MethodPost, "/auth/forgot-password", map[string]string{
		"email": "oauth@example.com",
	}, "")

	if existingRec.Code != http.StatusOK || unknownRec.Code != http.StatusOK || oauthRec.Code != http.StatusOK {
		t.Fatalf("forgot-password status mismatch: existing=%d unknown=%d oauth=%d",
			existingRec.Code, unknownRec.Code, oauthRec.Code)
	}
	if unknownRec.Body.String() != existingRec.Body.String() || oauthRec.Body.String() != existingRec.Body.String() {
		t.Fatalf("forgot-password body mismatch:\nexisting=%s\nunknown=%s\noauth=%s",
			existingRec.Body.String(), unknownRec.Body.String(), oauthRec.Body.String())
	}

	msgs := mail.messages()
	if len(msgs) != msgsBefore+1 {
		t.Fatalf("expected exactly 1 reset email sent, got %d", len(msgs)-msgsBefore)
	}
	firstReset := msgs[len(msgs)-1].Token
	firstResetHash := sha256Hex(firstReset)

	// Verify token is stored only as SHA-256 hash with ~1h TTL.
	st.mu.Lock()
	if _, rawStored := st.authTokens[firstReset]; rawStored {
		st.mu.Unlock()
		t.Fatal("raw reset token must not be stored")
	}
	storedTok, ok := st.authTokens[firstResetHash]
	if !ok {
		st.mu.Unlock()
		t.Fatal("expected hashed reset token in store")
	}
	ttl := time.Until(storedTok.ExpiresAt)
	st.mu.Unlock()
	if ttl < 55*time.Minute || ttl > 61*time.Minute {
		t.Fatalf("reset token TTL = %s, want ~1h", ttl)
	}

	// Issuing a second reset token invalidates the first reset token,
	// without invalidating Alice's unused email verification token.
	_ = doJSONRequest(t, h, http.MethodPost, "/auth/forgot-password", map[string]string{
		"email": "alice@example.com",
	}, "")
	msgs = mail.messages()
	secondReset := msgs[len(msgs)-1].Token

	oldResetRec := doJSONRequest(t, h, http.MethodPost, "/auth/reset-password", map[string]string{
		"token":    firstReset,
		"password": "new-password-2",
	}, "")
	if oldResetRec.Code != http.StatusBadRequest {
		t.Fatalf("invalidated reset token status = %d, want 400", oldResetRec.Code)
	}

	// Type isolation: verification token rejected on reset-password, reset token rejected on verify-email.
	crossTypeReset := doJSONRequest(t, h, http.MethodPost, "/auth/reset-password", map[string]string{
		"token":    aliceVerifyToken,
		"password": "new-password-2",
	}, "")
	if crossTypeReset.Code != http.StatusBadRequest {
		t.Fatalf("verification token used for reset status = %d, want 400", crossTypeReset.Code)
	}
	crossTypeVerify := doJSONRequest(t, h, http.MethodPost, "/auth/verify-email", map[string]string{
		"token": secondReset,
	}, "")
	if crossTypeVerify.Code != http.StatusBadRequest {
		t.Fatalf("reset token used for verify status = %d, want 400", crossTypeVerify.Code)
	}

	// Weak password is rejected and must NOT consume the valid reset token.
	weakRec := doJSONRequest(t, h, http.MethodPost, "/auth/reset-password", map[string]string{
		"token":    secondReset,
		"password": "short",
	}, "")
	if weakRec.Code != http.StatusBadRequest {
		t.Fatalf("weak password reset status = %d, want 400", weakRec.Code)
	}

	// Happy path password reset.
	resetRec := doJSONRequest(t, h, http.MethodPost, "/auth/reset-password", map[string]string{
		"token":    secondReset,
		"password": "new-password-2",
	}, "")
	if resetRec.Code != http.StatusOK {
		t.Fatalf("reset password status = %d, body = %s", resetRec.Code, resetRec.Body.String())
	}

	// Single-use: reusing the reset token fails.
	reuseRec := doJSONRequest(t, h, http.MethodPost, "/auth/reset-password", map[string]string{
		"token":    secondReset,
		"password": "another-password-3",
	}, "")
	if reuseRec.Code != http.StatusBadRequest {
		t.Fatalf("reused reset token status = %d, want 400", reuseRec.Code)
	}

	// Old password fails; new password succeeds.
	oldLogin := doJSONRequest(t, h, http.MethodPost, "/auth/login", map[string]string{
		"email":    "alice@example.com",
		"password": "old-password-1",
	}, "")
	if oldLogin.Code != http.StatusUnauthorized {
		t.Fatalf("login with old password status = %d, want 401", oldLogin.Code)
	}
	newLogin := doJSONRequest(t, h, http.MethodPost, "/auth/login", map[string]string{
		"email":    "alice@example.com",
		"password": "new-password-2",
	}, "")
	if newLogin.Code != http.StatusOK {
		t.Fatalf("login with new password status = %d, want 200", newLogin.Code)
	}

	// All of Alice's existing refresh tokens (both families) are revoked.
	for i, rt := range []string{aliceSession1.RefreshToken, aliceSession2.RefreshToken} {
		rec := doJSONRequest(t, h, http.MethodPost, "/auth/refresh", map[string]string{
			"refresh_token": rt,
		}, "")
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("alice session %d refresh after reset status = %d, want 401", i+1, rec.Code)
		}
	}

	// Bob's refresh token is unaffected.
	bobRefresh := doJSONRequest(t, h, http.MethodPost, "/auth/refresh", map[string]string{
		"refresh_token": bobSession.RefreshToken,
	}, "")
	if bobRefresh.Code != http.StatusOK {
		t.Fatalf("bob refresh after alice reset status = %d, want 200", bobRefresh.Code)
	}

	// Alice's original verification token was never invalidated by password reset requests.
	verifyAlice := doJSONRequest(t, h, http.MethodPost, "/auth/verify-email", map[string]string{
		"token": aliceVerifyToken,
	}, "")
	if verifyAlice.Code != http.StatusOK {
		t.Fatalf("alice verify email after password reset status = %d, body = %s", verifyAlice.Code, verifyAlice.Body.String())
	}
}

func TestPasswordResetExpiry(t *testing.T) {
	srv, st, mail := newTestServerWithEmailAuth(nil)
	h := srv.Handler()

	if rec := doJSONRequest(t, h, http.MethodPost, "/auth/register", map[string]string{
		"email":    "carol@example.com",
		"password": "old-password-1",
	}, ""); rec.Code != http.StatusCreated {
		t.Fatalf("register status = %d, body = %s", rec.Code, rec.Body.String())
	}

	if rec := doJSONRequest(t, h, http.MethodPost, "/auth/forgot-password", map[string]string{
		"email": "carol@example.com",
	}, ""); rec.Code != http.StatusOK {
		t.Fatalf("forgot-password status = %d, body = %s", rec.Code, rec.Body.String())
	}

	msgs := mail.messages()
	resetToken := msgs[len(msgs)-1].Token
	resetHash := sha256Hex(resetToken)

	// Expire the reset token.
	st.mu.Lock()
	st.authTokens[resetHash].ExpiresAt = time.Now().UTC().Add(-time.Minute)
	st.mu.Unlock()

	rec := doJSONRequest(t, h, http.MethodPost, "/auth/reset-password", map[string]string{
		"token":    resetToken,
		"password": "new-password-2",
	}, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expired reset token status = %d, want 400", rec.Code)
	}

	// Original password must still work.
	loginRec := doJSONRequest(t, h, http.MethodPost, "/auth/login", map[string]string{
		"email":    "carol@example.com",
		"password": "old-password-1",
	}, "")
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login with original password after expired reset status = %d, want 200", loginRec.Code)
	}
}
