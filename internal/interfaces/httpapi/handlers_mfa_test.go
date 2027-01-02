package httpapi

import (
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Achiket123/auth-service/internal/infrastructure/security"
)

func registerForMFA(t *testing.T, h http.Handler, email string) authResponse {
	t.Helper()
	rec := doJSONRequest(t, h, http.MethodPost, "/auth/register", map[string]string{
		"email": email, "password": "password123",
	}, "")
	if rec.Code != http.StatusCreated {
		t.Fatalf("register %s: status=%d body=%s", email, rec.Code, rec.Body.String())
	}
	var resp authResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	return resp
}

func loginForMFA(t *testing.T, h http.Handler, email string) authResponse {
	t.Helper()
	rec := doJSONRequest(t, h, http.MethodPost, "/auth/login", map[string]string{
		"email": email, "password": "password123",
	}, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("login %s: status=%d body=%s", email, rec.Code, rec.Body.String())
	}
	var resp authResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	return resp
}

func enrollAndConfirmMFA(t *testing.T, h http.Handler, accessToken string) (string, []string) {
	t.Helper()
	rec := doJSONRequest(t, h, http.MethodPost, "/auth/mfa/totp/enroll", nil, accessToken)
	if rec.Code != http.StatusOK {
		t.Fatalf("enroll: status=%d body=%s", rec.Code, rec.Body.String())
	}
	var enrollment mfaEnrollmentResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &enrollment); err != nil {
		t.Fatal(err)
	}
	if enrollment.Secret == "" || !strings.HasPrefix(enrollment.OTPAuthURL, "otpauth://totp/") {
		t.Fatalf("bad enrollment response: %+v", enrollment)
	}
	code, err := security.NewTOTPService().CodeAt(enrollment.Secret, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	rec = doJSONRequest(t, h, http.MethodPost, "/auth/mfa/totp/confirm",
		map[string]string{"code": code}, accessToken)
	if rec.Code != http.StatusOK {
		t.Fatalf("confirm: status=%d body=%s", rec.Code, rec.Body.String())
	}
	var confirm mfaConfirmResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &confirm); err != nil {
		t.Fatal(err)
	}
	if !confirm.Enabled || len(confirm.RecoveryCodes) != 10 {
		t.Fatalf("bad confirm response: %+v", confirm)
	}
	return enrollment.Secret, confirm.RecoveryCodes
}

func wrongTOTPCode(t *testing.T, secret string) string {
	t.Helper()
	svc := security.NewTOTPService()
	now := time.Now().UTC()
	valid := map[string]bool{}
	for _, skew := range []time.Duration{-30 * time.Second, 0, 30 * time.Second} {
		code, err := svc.CodeAt(secret, now.Add(skew))
		if err != nil {
			t.Fatal(err)
		}
		valid[code] = true
	}
	for _, candidate := range []string{"000000", "111111", "222222", "333333"} {
		if !valid[candidate] {
			return candidate
		}
	}
	t.Fatal("could not pick a wrong code")
	return ""
}

func TestTOTPEnrollmentLoginChallengeAndDisable(t *testing.T) {
	srv, _ := newTestServerWithStore(nil)
	h := srv.Handler()
	alice := registerForMFA(t, h, "alice@example.com")
	bob := registerForMFA(t, h, "bob@example.com")

	// Unauthenticated enrollment is rejected.
	if rec := doJSONRequest(t, h, http.MethodPost, "/auth/mfa/totp/enroll", nil, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth enroll status=%d, want 401", rec.Code)
	}
	// Status starts disabled for both users.
	for _, token := range []string{alice.AccessToken, bob.AccessToken} {
		rec := doJSONRequest(t, h, http.MethodGet, "/auth/mfa", nil, token)
		var status mfaStatusResponse
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &status) != nil || status.Enabled {
			t.Fatalf("initial status: code=%d body=%s", rec.Code, rec.Body.String())
		}
	}

	// Enroll Alice; pending enrollment must not gate login yet.
	rec := doJSONRequest(t, h, http.MethodPost, "/auth/mfa/totp/enroll", nil, alice.AccessToken)
	if rec.Code != http.StatusOK {
		t.Fatalf("enroll: status=%d body=%s", rec.Code, rec.Body.String())
	}
	var enrollment mfaEnrollmentResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &enrollment); err != nil {
		t.Fatal(err)
	}
	if login := loginForMFA(t, h, "alice@example.com"); login.MFARequired || login.AccessToken == "" {
		t.Fatal("pending enrollment must not require MFA at login")
	}
	// Wrong confirmation code is rejected; correct code enables MFA.
	if rec := doJSONRequest(t, h, http.MethodPost, "/auth/mfa/totp/confirm",
		map[string]string{"code": wrongTOTPCode(t, enrollment.Secret)}, alice.AccessToken); rec.Code != http.StatusUnauthorized {
		t.Fatalf("confirm wrong code status=%d, want 401", rec.Code)
	}
	confirmCode, err := security.NewTOTPService().CodeAt(enrollment.Secret, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	rec = doJSONRequest(t, h, http.MethodPost, "/auth/mfa/totp/confirm",
		map[string]string{"code": confirmCode}, alice.AccessToken)
	if rec.Code != http.StatusOK {
		t.Fatalf("confirm: status=%d body=%s", rec.Code, rec.Body.String())
	}
	var confirm mfaConfirmResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &confirm); err != nil {
		t.Fatal(err)
	}
	if len(confirm.RecoveryCodes) != 10 {
		t.Fatalf("recovery codes = %d, want 10", len(confirm.RecoveryCodes))
	}
	// Re-enrolling while enabled conflicts; Bob is unaffected (isolation).
	if rec := doJSONRequest(t, h, http.MethodPost, "/auth/mfa/totp/enroll", nil, alice.AccessToken); rec.Code != http.StatusConflict {
		t.Fatalf("re-enroll status=%d, want 409", rec.Code)
	}
	if login := loginForMFA(t, h, "bob@example.com"); login.MFARequired {
		t.Fatal("Bob must not be gated by Alice's MFA")
	}

	// Alice login now returns a challenge and no session tokens.
	challenge := loginForMFA(t, h, "alice@example.com")
	if !challenge.MFARequired || challenge.MFAChallengeToken == "" || challenge.AccessToken != "" || challenge.RefreshToken != "" {
		t.Fatalf("expected MFA challenge without tokens, got %+v", challenge)
	}
	// Wrong code fails; replaying the confirmation code fails (counter claimed).
	if rec := doJSONRequest(t, h, http.MethodPost, "/auth/login/mfa", map[string]string{
		"challenge_token": challenge.MFAChallengeToken, "code": wrongTOTPCode(t, enrollment.Secret),
	}, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("mfa wrong code status=%d, want 401", rec.Code)
	}
	if rec := doJSONRequest(t, h, http.MethodPost, "/auth/login/mfa", map[string]string{
		"challenge_token": challenge.MFAChallengeToken, "code": confirmCode,
	}, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("mfa replayed code status=%d, want 401", rec.Code)
	}
	// Recovery code completes login and issues a session.
	rec = doJSONRequest(t, h, http.MethodPost, "/auth/login/mfa", map[string]string{
		"challenge_token": challenge.MFAChallengeToken, "code": confirm.RecoveryCodes[0],
	}, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("mfa recovery login: status=%d body=%s", rec.Code, rec.Body.String())
	}
	var completed authResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &completed); err != nil {
		t.Fatal(err)
	}
	if completed.AccessToken == "" || completed.User == nil || completed.User.Email != "alice@example.com" {
		t.Fatalf("bad completed login: %+v", completed)
	}
	// Challenge is single-use.
	if rec := doJSONRequest(t, h, http.MethodPost, "/auth/login/mfa", map[string]string{
		"challenge_token": challenge.MFAChallengeToken, "code": confirm.RecoveryCodes[1],
	}, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("challenge reuse status=%d, want 401", rec.Code)
	}
	// Recovery codes are single-use.
	challenge2 := loginForMFA(t, h, "alice@example.com")
	if rec := doJSONRequest(t, h, http.MethodPost, "/auth/login/mfa", map[string]string{
		"challenge_token": challenge2.MFAChallengeToken, "code": confirm.RecoveryCodes[0],
	}, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("recovery reuse status=%d, want 401", rec.Code)
	}
	if rec := doJSONRequest(t, h, http.MethodPost, "/auth/login/mfa", map[string]string{
		"challenge_token": challenge2.MFAChallengeToken, "code": confirm.RecoveryCodes[1],
	}, ""); rec.Code != http.StatusOK {
		t.Fatalf("second recovery login status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Disable requires the password plus a code.
	if rec := doJSONRequest(t, h, http.MethodPost, "/auth/mfa/disable", map[string]string{
		"password": "wrong-password", "code": confirm.RecoveryCodes[2],
	}, completed.AccessToken); rec.Code != http.StatusUnauthorized {
		t.Fatalf("disable wrong password status=%d, want 401", rec.Code)
	}
	if rec := doJSONRequest(t, h, http.MethodPost, "/auth/mfa/disable", map[string]string{
		"password": "password123", "code": confirm.RecoveryCodes[2],
	}, completed.AccessToken); rec.Code != http.StatusOK {
		t.Fatalf("disable: status=%d body=%s", rec.Code, rec.Body.String())
	}
	if login := loginForMFA(t, h, "alice@example.com"); login.MFARequired || login.AccessToken == "" {
		t.Fatal("login after disable must issue tokens directly")
	}

	// Audit log records MFA events without leaking secrets.
	rec = doJSONRequest(t, h, http.MethodGet, "/audit-log?limit=200", nil, completed.AccessToken)
	if rec.Code != http.StatusOK {
		t.Fatalf("audit log status=%d", rec.Code)
	}
	body := rec.Body.String()
	for _, eventType := range []string{"mfa.enabled", "mfa.disabled", "auth.mfa_challenge_succeeded", "auth.mfa_challenge_failed"} {
		if !strings.Contains(body, eventType) {
			t.Fatalf("audit log missing %s: %s", eventType, body)
		}
	}
	for _, secret := range []string{enrollment.Secret, confirmCode, confirm.RecoveryCodes[0], challenge.MFAChallengeToken, "password123"} {
		if strings.Contains(body, secret) {
			t.Fatalf("audit log leaked secret %q", secret)
		}
	}
}

func TestMFAChallengeAttemptLimit(t *testing.T) {
	srv, _ := newTestServerWithStore(nil)
	h := srv.Handler()
	bob := registerForMFA(t, h, "bob@example.com")
	secret, recovery := enrollAndConfirmMFA(t, h, bob.AccessToken)

	challenge := loginForMFA(t, h, "bob@example.com")
	if !challenge.MFARequired {
		t.Fatal("expected MFA challenge")
	}
	for i := range 5 {
		rec := doJSONRequest(t, h, http.MethodPost, "/auth/login/mfa", map[string]string{
			"challenge_token": challenge.MFAChallengeToken, "code": wrongTOTPCode(t, secret),
		}, "")
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("failed attempt %d status=%d, want 401", i+1, rec.Code)
		}
	}
	// Even a valid recovery code no longer completes a locked challenge.
	rec := doJSONRequest(t, h, http.MethodPost, "/auth/login/mfa", map[string]string{
		"challenge_token": challenge.MFAChallengeToken, "code": recovery[0],
	}, "")
	// The challenge attempt limit and the login lockout both engage; either
	// 401 (challenge locked) or 429 (lockout) proves it cannot complete.
	if rec.Code != http.StatusUnauthorized && rec.Code != http.StatusTooManyRequests {
		t.Fatalf("locked challenge status=%d, want 401 or 429", rec.Code)
	}
	// A fresh login challenge still works.
	challenge2 := loginForMFA(t, h, "bob@example.com")
	rec = doJSONRequest(t, h, http.MethodPost, "/auth/login/mfa", map[string]string{
		"challenge_token": challenge2.MFAChallengeToken, "code": recovery[0],
	}, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("fresh challenge recovery login status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestMFAMigration(t *testing.T) {
	raw, err := os.ReadFile("../../../migrations/007_totp_mfa.sql")
	if err != nil {
		t.Fatalf("read migration 007_totp_mfa.sql: %v", err)
	}
	normalized := strings.Join(strings.Fields(strings.ToUpper(string(raw))), " ")
	for _, want := range []string{
		"CREATE TABLE IF NOT EXISTS USER_MFA",
		"CREATE TABLE IF NOT EXISTS MFA_RECOVERY_CODES",
		"CREATE TABLE IF NOT EXISTS MFA_LOGIN_CHALLENGES",
		"ON DELETE CASCADE",
		"LAST_USED_COUNTER BIGINT NOT NULL DEFAULT -1",
		"UNIQUE (USER_ID, CODE_HASH)",
		"TOKEN_HASH TEXT NOT NULL UNIQUE",
		"'MFA.ENABLED'",
		"'MFA.DISABLED'",
		"'AUTH.MFA_CHALLENGE_SUCCEEDED'",
		"'AUTH.MFA_CHALLENGE_FAILED'",
	} {
		if !strings.Contains(normalized, want) {
			t.Fatalf("migration missing %q", want)
		}
	}
}
