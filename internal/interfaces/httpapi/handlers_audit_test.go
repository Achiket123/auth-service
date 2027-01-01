package httpapi

import (
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/Achiket123/auth-service/internal/domain"
)

func fetchAuditLog(t *testing.T, h http.Handler, bearer, query string) auditLogResponse {
	t.Helper()
	rec := doJSONRequest(t, h, http.MethodGet, "/audit-log"+query, nil, bearer)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /audit-log%s status = %d, body = %s", query, rec.Code, rec.Body.String())
	}
	var resp auditLogResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode audit log: %v", err)
	}
	return resp
}

func auditEventTypes(resp auditLogResponse) map[string]int {
	counts := make(map[string]int)
	for _, event := range resp.Events {
		counts[event.EventType]++
	}
	return counts
}

func TestAuditLogRecordsAuthActionsAndIsOwnerScoped(t *testing.T) {
	srv, st := newTestServerWithStore(nil)
	h := srv.Handler()

	alice := registerTestUser(t, h, "alice@example.com")

	// Failed login against Alice's account.
	if rec := doJSONRequest(t, h, http.MethodPost, "/auth/login", map[string]string{
		"email": "alice@example.com", "password": "wrong-password",
	}, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("failed login status = %d, want 401", rec.Code)
	}
	// Failed login against an unknown account: recorded anonymously, must not
	// appear in anyone's audit log.
	if rec := doJSONRequest(t, h, http.MethodPost, "/auth/login", map[string]string{
		"email": "ghost@example.com", "password": "wrong-password",
	}, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unknown login status = %d, want 401", rec.Code)
	}

	loginRec := doJSONRequest(t, h, http.MethodPost, "/auth/login", map[string]string{
		"email": "alice@example.com", "password": "password123",
	}, "")
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login status = %d, body = %s", loginRec.Code, loginRec.Body.String())
	}
	var login authResponse
	if err := json.Unmarshal(loginRec.Body.Bytes(), &login); err != nil {
		t.Fatalf("decode login: %v", err)
	}

	// API key create + revoke.
	proj := createTestProject(t, h, login.AccessToken, "Alice App")
	keyRec := doJSONRequest(t, h, http.MethodPost, "/projects/"+proj.ID+"/api-keys",
		map[string]string{"name": "Backend"}, login.AccessToken)
	if keyRec.Code != http.StatusCreated {
		t.Fatalf("create api key status = %d, body = %s", keyRec.Code, keyRec.Body.String())
	}
	var created createAPIKeyResponse
	if err := json.Unmarshal(keyRec.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode api key: %v", err)
	}
	if rec := doJSONRequest(t, h, http.MethodPost,
		"/projects/"+proj.ID+"/api-keys/"+created.ID+"/revoke", nil, login.AccessToken); rec.Code != http.StatusOK {
		t.Fatalf("revoke api key status = %d, body = %s", rec.Code, rec.Body.String())
	}

	// Revoke other sessions (the registration session), then logout by refresh token.
	if rec := doJSONRequest(t, h, http.MethodPost, "/sessions/revoke-others", nil, login.AccessToken); rec.Code != http.StatusOK {
		t.Fatalf("revoke others status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if rec := doJSONRequest(t, h, http.MethodPost, "/auth/logout", map[string]string{
		"refresh_token": login.RefreshToken,
	}, ""); rec.Code != http.StatusOK {
		t.Fatalf("logout status = %d, body = %s", rec.Code, rec.Body.String())
	}

	resp := fetchAuditLog(t, h, login.AccessToken, "")
	counts := auditEventTypes(resp)
	for _, want := range []string{
		domain.AuditEventUserRegistered,
		domain.AuditEventLoginFailed,
		domain.AuditEventLoginSucceeded,
		domain.AuditEventAPIKeyCreated,
		domain.AuditEventAPIKeyRevoked,
		domain.AuditEventSessionsRevokedOthers,
		domain.AuditEventLogout,
	} {
		if counts[want] != 1 {
			t.Fatalf("audit event %q count = %d, want 1 (all: %v)", want, counts[want], counts)
		}
	}
	// Newest first: logout was the last action.
	if resp.Events[0].EventType != domain.AuditEventLogout {
		t.Fatalf("newest event = %q, want %q", resp.Events[0].EventType, domain.AuditEventLogout)
	}
	for _, event := range resp.Events {
		if event.Email != nil && *event.Email == "ghost@example.com" {
			t.Fatalf("unknown-account attempt leaked into Alice's audit log: %+v", event)
		}
	}

	// No secrets anywhere in the stored events or the response body.
	secrets := []string{"password123", "wrong-password", alice.RefreshToken, login.RefreshToken, login.AccessToken, created.Key}
	st.mu.Lock()
	stored, err := json.Marshal(st.audit)
	st.mu.Unlock()
	if err != nil {
		t.Fatalf("marshal stored audit events: %v", err)
	}
	bodyRec := doJSONRequest(t, h, http.MethodGet, "/audit-log", nil, login.AccessToken)
	for _, secret := range secrets {
		if secret == "" {
			continue
		}
		if strings.Contains(string(stored), secret) {
			t.Fatalf("stored audit events leaked secret %q", secret)
		}
		if strings.Contains(bodyRec.Body.String(), secret) {
			t.Fatalf("audit log response leaked secret %q", secret)
		}
	}

	// Owner isolation: Bob sees only his own registration.
	bob := registerTestUser(t, h, "bob@example.com")
	bobResp := fetchAuditLog(t, h, bob.AccessToken, "")
	if len(bobResp.Events) != 1 || bobResp.Events[0].EventType != domain.AuditEventUserRegistered {
		t.Fatalf("bob audit log = %+v, want only his registration", bobResp.Events)
	}
	if bobResp.Events[0].Email == nil || *bobResp.Events[0].Email != "bob@example.com" {
		t.Fatalf("bob audit email = %v, want bob@example.com", bobResp.Events[0].Email)
	}

	// Limit handling.
	limited := fetchAuditLog(t, h, login.AccessToken, "?limit=2")
	if len(limited.Events) != 2 {
		t.Fatalf("limit=2 returned %d events, want 2", len(limited.Events))
	}
	for _, query := range []string{"?limit=abc", "?limit=0", "?limit=-1"} {
		if rec := doJSONRequest(t, h, http.MethodGet, "/audit-log"+query, nil, login.AccessToken); rec.Code != http.StatusBadRequest {
			t.Fatalf("GET /audit-log%s status = %d, want 400", query, rec.Code)
		}
	}

	// Unauthenticated.
	if rec := doJSONRequest(t, h, http.MethodGet, "/audit-log", nil, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated audit log status = %d, want 401", rec.Code)
	}
}

func TestAuditLogRecordsEmailVerificationAndPasswordReset(t *testing.T) {
	srv, _, mail := newTestServerWithEmailAuth(nil)
	h := srv.Handler()

	alice := registerTestUser(t, h, "alice@example.com")

	var verifyToken string
	for _, msg := range mail.messages() {
		if msg.Kind == domain.TokenTypeEmailVerification {
			verifyToken = msg.Token
		}
	}
	if verifyToken == "" {
		t.Fatal("no verification token captured")
	}
	if rec := doJSONRequest(t, h, http.MethodPost, "/auth/verify-email",
		map[string]string{"token": verifyToken}, ""); rec.Code != http.StatusOK {
		t.Fatalf("verify email status = %d, body = %s", rec.Code, rec.Body.String())
	}

	if rec := doJSONRequest(t, h, http.MethodPost, "/auth/forgot-password",
		map[string]string{"email": "alice@example.com"}, ""); rec.Code != http.StatusOK {
		t.Fatalf("forgot password status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var resetToken string
	for _, msg := range mail.messages() {
		if msg.Kind == domain.TokenTypePasswordReset {
			resetToken = msg.Token
		}
	}
	if resetToken == "" {
		t.Fatal("no password reset token captured")
	}
	if rec := doJSONRequest(t, h, http.MethodPost, "/auth/reset-password", map[string]string{
		"token": resetToken, "password": "new-password-456",
	}, ""); rec.Code != http.StatusOK {
		t.Fatalf("reset password status = %d, body = %s", rec.Code, rec.Body.String())
	}

	// Access tokens are stateless, so Alice can still read her audit log.
	resp := fetchAuditLog(t, h, alice.AccessToken, "")
	counts := auditEventTypes(resp)
	for _, want := range []string{
		domain.AuditEventUserRegistered,
		domain.AuditEventEmailVerified,
		domain.AuditEventPasswordResetRequested,
		domain.AuditEventPasswordResetCompleted,
	} {
		if counts[want] != 1 {
			t.Fatalf("audit event %q count = %d, want 1 (all: %v)", want, counts[want], counts)
		}
	}

	bodyRec := doJSONRequest(t, h, http.MethodGet, "/audit-log", nil, alice.AccessToken)
	for _, secret := range []string{verifyToken, resetToken, "new-password-456", "password123"} {
		if strings.Contains(bodyRec.Body.String(), secret) {
			t.Fatalf("audit log response leaked secret %q", secret)
		}
	}
}

func TestAuditLogMigration(t *testing.T) {
	raw, err := os.ReadFile("../../../migrations/006_audit_log.sql")
	if err != nil {
		t.Fatalf("read migration 006_audit_log.sql: %v", err)
	}
	normalized := strings.Join(strings.Fields(strings.ToUpper(string(raw))), " ")

	checks := []string{
		"CREATE TABLE IF NOT EXISTS AUDIT_EVENTS",
		"USER_ID UUID REFERENCES USERS(ID) ON DELETE SET NULL",
		"EVENT_TYPE TEXT NOT NULL CHECK",
		"'USER.REGISTERED'",
		"'AUTH.LOGIN_SUCCEEDED'",
		"'AUTH.LOGIN_FAILED'",
		"'AUTH.LOGOUT'",
		"'AUTH.EMAIL_VERIFIED'",
		"'AUTH.PASSWORD_RESET_COMPLETED'",
		"'AUTH.REFRESH_TOKEN_REUSE_DETECTED'",
		"'SESSION.REVOKED'",
		"'API_KEY.CREATED'",
		"'API_KEY.REVOKED'",
		"METADATA JSONB NOT NULL DEFAULT '{}'::JSONB",
		"IDX_AUDIT_EVENTS_USER_CREATED",
	}
	for _, want := range checks {
		if !strings.Contains(normalized, want) {
			t.Fatalf("migration 006_audit_log.sql missing %q\nSQL:\n%s", want, string(raw))
		}
	}
}
