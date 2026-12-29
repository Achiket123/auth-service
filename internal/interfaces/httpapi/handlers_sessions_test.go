package httpapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func doJSONRequestWithMeta(t *testing.T, h http.Handler, method, path string, body any, bearer, userAgent, xff, remoteAddr string) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatalf("encode request: %v", err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if userAgent != "" {
		req.Header.Set("User-Agent", userAgent)
	}
	if xff != "" {
		req.Header.Set("X-Forwarded-For", xff)
	}
	if remoteAddr != "" {
		req.RemoteAddr = remoteAddr
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestSessionsUnauthenticatedReturns401(t *testing.T) {
	h := newTestServer().Handler()
	sessID := "550e8400-e29b-41d4-a716-446655440000"

	cases := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/sessions"},
		{http.MethodPost, "/sessions/" + sessID + "/revoke"},
		{http.MethodPost, "/sessions/revoke-others"},
		{http.MethodPost, "/sessions/current/logout"},
	}

	for _, tc := range cases {
		rec := doJSONRequest(t, h, tc.method, tc.path, nil, "")
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s status = %d, want 401", tc.method, tc.path, rec.Code)
		}
	}
}

func TestSessionsListMetadataRefreshAndNoTokenLeak(t *testing.T) {
	srv, st := newTestServerWithStore(nil)
	h := srv.Handler()

	macUA := "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
	linuxUA := "Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0"

	// Register creates session 1 (macOS Chrome, X-Forwarded-For client IP).
	regRec := doJSONRequestWithMeta(t, h, http.MethodPost, "/auth/register", map[string]string{
		"email":    "alice@example.com",
		"password": "password123",
	}, "", macUA, "203.0.113.10, 10.0.0.1", "10.0.0.1:4000")
	if regRec.Code != http.StatusCreated {
		t.Fatalf("register status = %d, body = %s", regRec.Code, regRec.Body.String())
	}
	var sess1 authResponse
	if err := json.Unmarshal(regRec.Body.Bytes(), &sess1); err != nil {
		t.Fatalf("decode sess1: %v", err)
	}

	// Login creates session 2 (Linux Firefox, RemoteAddr IP).
	loginRec := doJSONRequestWithMeta(t, h, http.MethodPost, "/auth/login", map[string]string{
		"email":    "alice@example.com",
		"password": "password123",
	}, "", linuxUA, "", "198.51.100.7:51234")
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login status = %d, body = %s", loginRec.Code, loginRec.Body.String())
	}
	var sess2 authResponse
	if err := json.Unmarshal(loginRec.Body.Bytes(), &sess2); err != nil {
		t.Fatalf("decode sess2: %v", err)
	}

	// Refresh session 2 with a new IP and no User-Agent: IP updates, User-Agent preserved,
	// session_created_at preserved, last_used_at advances.
	time.Sleep(5 * time.Millisecond)
	listBeforeRec := doJSONRequest(t, h, http.MethodGet, "/sessions", nil, sess2.AccessToken)
	if listBeforeRec.Code != http.StatusOK {
		t.Fatalf("list before refresh status = %d, body = %s", listBeforeRec.Code, listBeforeRec.Body.String())
	}
	var beforeResp sessionsListResponse
	if err := json.Unmarshal(listBeforeRec.Body.Bytes(), &beforeResp); err != nil {
		t.Fatalf("decode before list: %v", err)
	}
	if len(beforeResp.Sessions) != 2 {
		t.Fatalf("got %d sessions, want 2", len(beforeResp.Sessions))
	}

	var beforeSess2 sessionResponse
	for _, s := range beforeResp.Sessions {
		if s.IsCurrent {
			beforeSess2 = s
		}
	}
	if beforeSess2.ID == "" {
		t.Fatal("expected current session to be flagged is_current=true")
	}

	time.Sleep(5 * time.Millisecond)
	refRec := doJSONRequestWithMeta(t, h, http.MethodPost, "/auth/refresh", map[string]string{
		"refresh_token": sess2.RefreshToken,
	}, "", "", "", "198.51.100.99:60000")
	if refRec.Code != http.StatusOK {
		t.Fatalf("refresh status = %d, body = %s", refRec.Code, refRec.Body.String())
	}
	var refResp authResponse
	if err := json.Unmarshal(refRec.Body.Bytes(), &refResp); err != nil {
		t.Fatalf("decode refresh response: %v", err)
	}

	// List sessions using the rotated access token (sid must remain the same session family).
	listRec := doJSONRequest(t, h, http.MethodGet, "/sessions", nil, refResp.AccessToken)
	if listRec.Code != http.StatusOK {
		t.Fatalf("list sessions status = %d, body = %s", listRec.Code, listRec.Body.String())
	}
	rawBody := listRec.Body.String()

	// Ensure neither plaintext refresh tokens nor SHA-256 hashes ever appear in the API response.
	for _, forbidden := range []string{
		sess1.RefreshToken,
		sess2.RefreshToken,
		refResp.RefreshToken,
		sha256Hex(sess1.RefreshToken),
		sha256Hex(sess2.RefreshToken),
		sha256Hex(refResp.RefreshToken),
		"token_hash",
	} {
		if strings.Contains(rawBody, forbidden) {
			t.Fatalf("sessions response leaked %q: %s", forbidden, rawBody)
		}
	}

	var listResp sessionsListResponse
	if err := json.Unmarshal(listRec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("decode sessions list: %v", err)
	}
	if len(listResp.Sessions) != 2 {
		t.Fatalf("got %d sessions, want 2", len(listResp.Sessions))
	}

	var gotCurrent, gotOther *sessionResponse
	for i := range listResp.Sessions {
		s := &listResp.Sessions[i]
		if s.IsCurrent {
			gotCurrent = s
		} else {
			gotOther = s
		}
	}
	if gotCurrent == nil || gotOther == nil {
		t.Fatalf("expected exactly one current and one other session, got %+v", listResp.Sessions)
	}
	if gotCurrent.ID != beforeSess2.ID {
		t.Fatalf("rotated access token changed session id: %s -> %s", beforeSess2.ID, gotCurrent.ID)
	}
	if !gotCurrent.CreatedAt.Equal(beforeSess2.CreatedAt) {
		t.Fatalf("refresh must preserve session created_at: %v -> %v", beforeSess2.CreatedAt, gotCurrent.CreatedAt)
	}
	if gotCurrent.LastUsedAt == nil || beforeSess2.LastUsedAt == nil || !gotCurrent.LastUsedAt.After(*beforeSess2.LastUsedAt) {
		t.Fatalf("expected last_used_at to advance on refresh: before=%v after=%v", beforeSess2.LastUsedAt, gotCurrent.LastUsedAt)
	}
	if gotCurrent.UserAgent == nil || *gotCurrent.UserAgent != linuxUA {
		t.Fatalf("expected user_agent preserved across refresh, got %v", gotCurrent.UserAgent)
	}
	if gotCurrent.Device == nil || *gotCurrent.Device != "Firefox on Linux" {
		t.Fatalf("expected device %q, got %v", "Firefox on Linux", gotCurrent.Device)
	}
	if gotCurrent.IPAddress == nil || *gotCurrent.IPAddress != "198.51.100.99" {
		t.Fatalf("expected updated ip %q, got %v", "198.51.100.99", gotCurrent.IPAddress)
	}
	if gotOther.Device == nil || *gotOther.Device != "Chrome on macOS" {
		t.Fatalf("expected other device %q, got %v", "Chrome on macOS", gotOther.Device)
	}
	if gotOther.IPAddress == nil || *gotOther.IPAddress != "203.0.113.10" {
		t.Fatalf("expected other ip %q, got %v", "203.0.113.10", gotOther.IPAddress)
	}

	// Verify only hashed tokens are stored in memory store.
	st.mu.Lock()
	if _, rawStored := st.tokens[refResp.RefreshToken]; rawStored {
		st.mu.Unlock()
		t.Fatal("raw refresh token must not be stored")
	}
	if _, ok := st.tokens[sha256Hex(refResp.RefreshToken)]; !ok {
		st.mu.Unlock()
		t.Fatal("expected hashed refresh token in store")
	}
	st.mu.Unlock()

	// Session with no metadata returns null device/user_agent/ip_address.
	noMetaRec := doJSONRequestWithMeta(t, h, http.MethodPost, "/auth/login", map[string]string{
		"email":    "alice@example.com",
		"password": "password123",
	}, "", "", "", "invalid-addr")
	if noMetaRec.Code != http.StatusOK {
		t.Fatalf("no-meta login status = %d", noMetaRec.Code)
	}
	var sess3 authResponse
	if err := json.Unmarshal(noMetaRec.Body.Bytes(), &sess3); err != nil {
		t.Fatalf("decode sess3: %v", err)
	}
	list3Rec := doJSONRequest(t, h, http.MethodGet, "/sessions", nil, sess3.AccessToken)
	var list3Resp sessionsListResponse
	if err := json.Unmarshal(list3Rec.Body.Bytes(), &list3Resp); err != nil {
		t.Fatalf("decode list3: %v", err)
	}
	for _, s := range list3Resp.Sessions {
		if s.IsCurrent {
			if s.Device != nil || s.UserAgent != nil || s.IPAddress != nil {
				t.Fatalf("expected nil metadata fields when unavailable, got %+v", s)
			}
		}
	}
}

func TestSessionsRevokeOwnershipAndAntiEnumeration(t *testing.T) {
	srv, st := newTestServerWithStore(nil)
	h := srv.Handler()

	alice1 := registerTestUser(t, h, "alice@example.com")
	alice2Rec := doJSONRequest(t, h, http.MethodPost, "/auth/login", map[string]string{
		"email":    "alice@example.com",
		"password": "password123",
	}, "")
	var alice2 authResponse
	if err := json.Unmarshal(alice2Rec.Body.Bytes(), &alice2); err != nil {
		t.Fatalf("decode alice2: %v", err)
	}

	bob := registerTestUser(t, h, "bob@example.com")

	// Alice lists her sessions and finds alice2's session ID.
	aliceListRec := doJSONRequest(t, h, http.MethodGet, "/sessions", nil, alice1.AccessToken)
	var aliceList sessionsListResponse
	if err := json.Unmarshal(aliceListRec.Body.Bytes(), &aliceList); err != nil {
		t.Fatalf("decode alice list: %v", err)
	}
	if len(aliceList.Sessions) != 2 {
		t.Fatalf("alice sessions = %d, want 2", len(aliceList.Sessions))
	}
	var alice2SessionID string
	for _, s := range aliceList.Sessions {
		if !s.IsCurrent {
			alice2SessionID = s.ID
		}
	}

	// Bob gets 404 when attempting to revoke Alice's session (same as missing/invalid UUID).
	bobRevoke := doJSONRequest(t, h, http.MethodPost, "/sessions/"+alice2SessionID+"/revoke", nil, bob.AccessToken)
	missingRevoke := doJSONRequest(t, h, http.MethodPost, "/sessions/550e8400-e29b-41d4-a716-446655440000/revoke", nil, bob.AccessToken)
	badUUIDRevoke := doJSONRequest(t, h, http.MethodPost, "/sessions/not-a-uuid/revoke", nil, bob.AccessToken)

	for name, rec := range map[string]*httptest.ResponseRecorder{
		"other_user":   bobRevoke,
		"nonexistent":  missingRevoke,
		"invalid_uuid": badUUIDRevoke,
	} {
		if rec.Code != http.StatusNotFound {
			t.Fatalf("%s revoke status = %d, want 404 (body=%s)", name, rec.Code, rec.Body.String())
		}
		if rec.Body.String() != missingRevoke.Body.String() {
			t.Fatalf("%s revoke body %q differs from missing body %q", name, rec.Body.String(), missingRevoke.Body.String())
		}
	}

	// Bob's list never contains Alice's sessions.
	bobListRec := doJSONRequest(t, h, http.MethodGet, "/sessions", nil, bob.AccessToken)
	var bobList sessionsListResponse
	if err := json.Unmarshal(bobListRec.Body.Bytes(), &bobList); err != nil {
		t.Fatalf("decode bob list: %v", err)
	}
	if len(bobList.Sessions) != 1 || !bobList.Sessions[0].IsCurrent {
		t.Fatalf("unexpected bob sessions: %+v", bobList.Sessions)
	}

	// Alice revokes her second session.
	revokeRec := doJSONRequest(t, h, http.MethodPost, "/sessions/"+alice2SessionID+"/revoke", nil, alice1.AccessToken)
	if revokeRec.Code != http.StatusOK {
		t.Fatalf("alice revoke status = %d, body = %s", revokeRec.Code, revokeRec.Body.String())
	}

	// Revoking the already-revoked session returns 404 (anti-enumeration consistency).
	revokeAgainRec := doJSONRequest(t, h, http.MethodPost, "/sessions/"+alice2SessionID+"/revoke", nil, alice1.AccessToken)
	if revokeAgainRec.Code != http.StatusNotFound {
		t.Fatalf("second revoke status = %d, want 404", revokeAgainRec.Code)
	}

	// Alice's second refresh token can no longer be used; alice1 still works.
	if rec := doJSONRequest(t, h, http.MethodPost, "/auth/refresh", map[string]string{
		"refresh_token": alice2.RefreshToken,
	}, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("revoked alice2 refresh status = %d, want 401", rec.Code)
	}
	if rec := doJSONRequest(t, h, http.MethodPost, "/auth/refresh", map[string]string{
		"refresh_token": alice1.RefreshToken,
	}, ""); rec.Code != http.StatusOK {
		t.Fatalf("active alice1 refresh status = %d, want 200", rec.Code)
	}

	// Expired session is excluded from list and returns 404 on revoke.
	expiredLogin := doJSONRequest(t, h, http.MethodPost, "/auth/login", map[string]string{
		"email":    "alice@example.com",
		"password": "password123",
	}, "")
	var aliceExpired authResponse
	if err := json.Unmarshal(expiredLogin.Body.Bytes(), &aliceExpired); err != nil {
		t.Fatalf("decode expired login: %v", err)
	}
	expiredHash := sha256Hex(aliceExpired.RefreshToken)
	st.mu.Lock()
	expiredFamilyID := st.tokens[expiredHash].FamilyID
	st.tokens[expiredHash].ExpiresAt = time.Now().UTC().Add(-time.Minute)
	st.mu.Unlock()

	afterExpireList := doJSONRequest(t, h, http.MethodGet, "/sessions", nil, alice1.AccessToken)
	var afterExpireResp sessionsListResponse
	if err := json.Unmarshal(afterExpireList.Body.Bytes(), &afterExpireResp); err != nil {
		t.Fatalf("decode after expire list: %v", err)
	}
	for _, s := range afterExpireResp.Sessions {
		if s.ID == expiredFamilyID {
			t.Fatal("expired session must not be listed")
		}
	}
	if rec := doJSONRequest(t, h, http.MethodPost, "/sessions/"+expiredFamilyID+"/revoke", nil, alice1.AccessToken); rec.Code != http.StatusNotFound {
		t.Fatalf("revoke expired session status = %d, want 404", rec.Code)
	}
}

func TestRevokeOtherSessionsAndLogoutCurrent(t *testing.T) {
	srv, _ := newTestServerWithStore(nil)
	h := srv.Handler()

	alice1 := registerTestUser(t, h, "alice@example.com")
	loginExtra := func() authResponse {
		t.Helper()
		rec := doJSONRequest(t, h, http.MethodPost, "/auth/login", map[string]string{
			"email":    "alice@example.com",
			"password": "password123",
		}, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("login status = %d, body = %s", rec.Code, rec.Body.String())
		}
		var resp authResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode login: %v", err)
		}
		return resp
	}
	alice2 := loginExtra()
	alice3 := loginExtra()
	bob := registerTestUser(t, h, "bob@example.com")

	// Revoke all other sessions from alice1.
	revokeOthersRec := doJSONRequest(t, h, http.MethodPost, "/sessions/revoke-others", nil, alice1.AccessToken)
	if revokeOthersRec.Code != http.StatusOK {
		t.Fatalf("revoke-others status = %d, body = %s", revokeOthersRec.Code, revokeOthersRec.Body.String())
	}
	var othersResp revokeOtherSessionsResponse
	if err := json.Unmarshal(revokeOthersRec.Body.Bytes(), &othersResp); err != nil {
		t.Fatalf("decode revoke-others response: %v", err)
	}
	if othersResp.RevokedCount != 2 {
		t.Fatalf("revoked_count = %d, want 2", othersResp.RevokedCount)
	}

	// alice2 and alice3 are revoked; alice1 and bob remain active.
	for i, rt := range []string{alice2.RefreshToken, alice3.RefreshToken} {
		if rec := doJSONRequest(t, h, http.MethodPost, "/auth/refresh", map[string]string{
			"refresh_token": rt,
		}, ""); rec.Code != http.StatusUnauthorized {
			t.Fatalf("alice extra session %d refresh status = %d, want 401", i+2, rec.Code)
		}
	}
	if rec := doJSONRequest(t, h, http.MethodPost, "/auth/refresh", map[string]string{
		"refresh_token": bob.RefreshToken,
	}, ""); rec.Code != http.StatusOK {
		t.Fatalf("bob refresh status = %d, want 200", rec.Code)
	}

	// alice1 lists only itself.
	listRec := doJSONRequest(t, h, http.MethodGet, "/sessions", nil, alice1.AccessToken)
	var listResp sessionsListResponse
	if err := json.Unmarshal(listRec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("decode list after revoke-others: %v", err)
	}
	if len(listResp.Sessions) != 1 || !listResp.Sessions[0].IsCurrent {
		t.Fatalf("expected only current session remaining, got %+v", listResp.Sessions)
	}

	// Logout current session revokes alice1 and is idempotent.
	logoutRec := doJSONRequest(t, h, http.MethodPost, "/sessions/current/logout", nil, alice1.AccessToken)
	if logoutRec.Code != http.StatusOK {
		t.Fatalf("logout current status = %d, body = %s", logoutRec.Code, logoutRec.Body.String())
	}
	logoutAgainRec := doJSONRequest(t, h, http.MethodPost, "/sessions/current/logout", nil, alice1.AccessToken)
	if logoutAgainRec.Code != http.StatusOK {
		t.Fatalf("second logout current status = %d, want 200", logoutAgainRec.Code)
	}
	if rec := doJSONRequest(t, h, http.MethodPost, "/auth/refresh", map[string]string{
		"refresh_token": alice1.RefreshToken,
	}, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("logged out alice1 refresh status = %d, want 401", rec.Code)
	}

	// Legacy access token without sid claim returns 400 on session-scoped actions.
	legacyToken, err := (fakeAccessTokens{secret: []byte("test-jwt-secret-key")}).Issue(alice1.User.ID, alice1.User.Email, "", 15*time.Minute)
	if err != nil {
		t.Fatalf("issue legacy token: %v", err)
	}
	if rec := doJSONRequest(t, h, http.MethodPost, "/sessions/revoke-others", nil, legacyToken); rec.Code != http.StatusBadRequest {
		t.Fatalf("legacy revoke-others status = %d, want 400", rec.Code)
	}
	if rec := doJSONRequest(t, h, http.MethodPost, "/sessions/current/logout", nil, legacyToken); rec.Code != http.StatusBadRequest {
		t.Fatalf("legacy logout current status = %d, want 400", rec.Code)
	}
	// Legacy token can still list sessions (all with is_current=false).
	legacyListRec := doJSONRequest(t, h, http.MethodGet, "/sessions", nil, legacyToken)
	if legacyListRec.Code != http.StatusOK {
		t.Fatalf("legacy list sessions status = %d, want 200", legacyListRec.Code)
	}
}

func TestSessionMetadataMigration(t *testing.T) {
	raw, err := os.ReadFile("../../../migrations/005_session_metadata.sql")
	if err != nil {
		t.Fatalf("read migration 005_session_metadata.sql: %v", err)
	}
	normalized := strings.Join(strings.Fields(strings.ToUpper(string(raw))), " ")

	checks := []string{
		"ALTER TABLE REFRESH_TOKENS",
		"ADD COLUMN IF NOT EXISTS USER_AGENT TEXT",
		"ADD COLUMN IF NOT EXISTS IP_ADDRESS TEXT",
		"ADD COLUMN IF NOT EXISTS LAST_USED_AT TIMESTAMPTZ",
		"ADD COLUMN IF NOT EXISTS SESSION_CREATED_AT TIMESTAMPTZ",
		"SET SESSION_CREATED_AT = CREATED_AT",
		"IDX_REFRESH_TOKENS_USER_ACTIVE",
	}
	for _, want := range checks {
		if !strings.Contains(normalized, want) {
			t.Fatalf("migration 005_session_metadata.sql missing %q\nSQL:\n%s", want, string(raw))
		}
	}
}
