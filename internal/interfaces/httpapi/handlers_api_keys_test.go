package httpapi

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/Achiket123/auth-service/internal/domain"
)

func createTestProject(t *testing.T, h http.Handler, bearer, name string) projectResponse {
	t.Helper()
	rec := doJSONRequest(t, h, http.MethodPost, "/projects", map[string]any{
		"name":         name,
		"auth_methods": []string{"email_password", "google_oauth"},
	}, bearer)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create project %s status = %d, body = %s", name, rec.Code, rec.Body.String())
	}
	var proj projectResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &proj); err != nil {
		t.Fatalf("decode project %s: %v", name, err)
	}
	return proj
}

func TestAPIKeysUnauthenticatedReturns401(t *testing.T) {
	h := newTestServer().Handler()
	projID := "550e8400-e29b-41d4-a716-446655440000"
	keyID := "660e8400-e29b-41d4-a716-446655440000"

	cases := []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodPost, "/projects/" + projID + "/api-keys", map[string]string{"name": "Backend"}},
		{http.MethodGet, "/projects/" + projID + "/api-keys", nil},
		{http.MethodPost, "/projects/" + projID + "/api-keys/" + keyID + "/revoke", nil},
	}

	for _, tc := range cases {
		rec := doJSONRequest(t, h, tc.method, tc.path, tc.body, "")
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s status = %d, want 401", tc.method, tc.path, rec.Code)
		}
	}
}

func TestAPIKeysLifecycleAndHashing(t *testing.T) {
	srv, st := newTestServerWithStore(nil)
	h := srv.Handler()
	alice := registerTestUser(t, h, "alice@example.com")
	proj := createTestProject(t, h, alice.AccessToken, "Alice App")
	otherProj := createTestProject(t, h, alice.AccessToken, "Alice Other App")

	// Validation errors.
	badNames := []string{"", "   ", strings.Repeat("x", domain.MaxAPIKeyNameLen+1)}
	for _, name := range badNames {
		rec := doJSONRequest(t, h, http.MethodPost, "/projects/"+proj.ID+"/api-keys", map[string]string{
			"name": name,
		}, alice.AccessToken)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("create api key name=%q status = %d, want 400 (body=%s)", name, rec.Code, rec.Body.String())
		}
	}

	// Invalid UUIDs return 404.
	if rec := doJSONRequest(t, h, http.MethodPost, "/projects/not-a-uuid/api-keys", map[string]string{"name": "Key"}, alice.AccessToken); rec.Code != http.StatusNotFound {
		t.Fatalf("create with bad project UUID status = %d, want 404", rec.Code)
	}
	if rec := doJSONRequest(t, h, http.MethodGet, "/projects/not-a-uuid/api-keys", nil, alice.AccessToken); rec.Code != http.StatusNotFound {
		t.Fatalf("list with bad project UUID status = %d, want 404", rec.Code)
	}
	if rec := doJSONRequest(t, h, http.MethodPost, "/projects/"+proj.ID+"/api-keys/not-a-uuid/revoke", nil, alice.AccessToken); rec.Code != http.StatusNotFound {
		t.Fatalf("revoke with bad key UUID status = %d, want 404", rec.Code)
	}

	// Create API key.
	createRec := doJSONRequest(t, h, http.MethodPost, "/projects/"+proj.ID+"/api-keys", map[string]string{
		"name": "  Server Key  ",
	}, alice.AccessToken)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create api key status = %d, body = %s", createRec.Code, createRec.Body.String())
	}
	var created createAPIKeyResponse
	if err := json.Unmarshal(createRec.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode created api key: %v", err)
	}
	if created.Key == "" || !strings.HasPrefix(created.Key, domain.APIKeyPrefix) {
		t.Fatalf("unexpected plaintext key: %q", created.Key)
	}
	if created.Name != "Server Key" {
		t.Fatalf("name = %q, want %q", created.Name, "Server Key")
	}
	if created.ProjectID != proj.ID {
		t.Fatalf("project_id = %q, want %q", created.ProjectID, proj.ID)
	}
	if !strings.HasPrefix(created.Key, created.Prefix) {
		t.Fatalf("key %q does not start with prefix %q", created.Key, created.Prefix)
	}
	if !strings.HasSuffix(created.Key, created.Last4) || len(created.Last4) != 4 {
		t.Fatalf("key %q does not end with last4 %q", created.Key, created.Last4)
	}
	if created.CreatedAt.IsZero() {
		t.Fatal("expected non-zero created_at")
	}
	if created.LastUsedAt != nil || created.RevokedAt != nil {
		t.Fatalf("expected nil last_used_at and revoked_at on create, got %+v", created)
	}
	if strings.Contains(createRec.Body.String(), "key_hash") {
		t.Fatalf("create response must not leak key_hash: %s", createRec.Body.String())
	}

	// Verify only SHA-256 hash is stored.
	sum := sha256.Sum256([]byte(created.Key))
	wantHash := hex.EncodeToString(sum[:])
	stored := st.apiKeys[created.ID]
	if stored == nil {
		t.Fatal("expected key record in store")
	}
	if stored.KeyHash != wantHash {
		t.Fatalf("stored key_hash = %q, want %q", stored.KeyHash, wantHash)
	}
	if stored.KeyHash == created.Key {
		t.Fatal("stored key_hash must not equal plaintext key")
	}

	// List API keys omits plaintext key and hash, includes identification & timestamp fields.
	listRec := doJSONRequest(t, h, http.MethodGet, "/projects/"+proj.ID+"/api-keys", nil, alice.AccessToken)
	if listRec.Code != http.StatusOK {
		t.Fatalf("list api keys status = %d, body = %s", listRec.Code, listRec.Body.String())
	}
	rawList := listRec.Body.String()
	if strings.Contains(rawList, created.Key) {
		t.Fatalf("list response leaked plaintext key: %s", rawList)
	}
	if strings.Contains(rawList, wantHash) || strings.Contains(rawList, "key_hash") {
		t.Fatalf("list response leaked key hash: %s", rawList)
	}
	for _, field := range []string{`"prefix"`, `"last4"`, `"name"`, `"created_at"`, `"last_used_at":null`, `"revoked_at":null`} {
		if !strings.Contains(rawList, field) {
			t.Fatalf("list response missing %s: %s", field, rawList)
		}
	}
	var listResp apiKeysListResponse
	if err := json.Unmarshal(listRec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("decode list response: %v", err)
	}
	if len(listResp.APIKeys) != 1 || listResp.APIKeys[0].ID != created.ID {
		t.Fatalf("unexpected api key list: %+v", listResp.APIKeys)
	}

	// Cannot revoke a key using a different project ID.
	wrongProjRec := doJSONRequest(t, h, http.MethodPost, "/projects/"+otherProj.ID+"/api-keys/"+created.ID+"/revoke", nil, alice.AccessToken)
	if wrongProjRec.Code != http.StatusNotFound {
		t.Fatalf("revoke via wrong project status = %d, want 404", wrongProjRec.Code)
	}

	// Revoke sets revoked_at and is idempotent.
	revokeRec := doJSONRequest(t, h, http.MethodPost, "/projects/"+proj.ID+"/api-keys/"+created.ID+"/revoke", nil, alice.AccessToken)
	if revokeRec.Code != http.StatusOK {
		t.Fatalf("revoke status = %d, body = %s", revokeRec.Code, revokeRec.Body.String())
	}
	var revoked apiKeyResponse
	if err := json.Unmarshal(revokeRec.Body.Bytes(), &revoked); err != nil {
		t.Fatalf("decode revoked api key: %v", err)
	}
	if revoked.RevokedAt == nil {
		t.Fatal("expected revoked_at to be set")
	}

	revokeAgainRec := doJSONRequest(t, h, http.MethodPost, "/projects/"+proj.ID+"/api-keys/"+created.ID+"/revoke", nil, alice.AccessToken)
	if revokeAgainRec.Code != http.StatusOK {
		t.Fatalf("second revoke status = %d, body = %s", revokeAgainRec.Code, revokeAgainRec.Body.String())
	}
	var revokedAgain apiKeyResponse
	if err := json.Unmarshal(revokeAgainRec.Body.Bytes(), &revokedAgain); err != nil {
		t.Fatalf("decode second revoked api key: %v", err)
	}
	if revokedAgain.RevokedAt == nil || !revokedAgain.RevokedAt.Equal(*revoked.RevokedAt) {
		t.Fatalf("idempotent revoke changed revoked_at: %v -> %v", revoked.RevokedAt, revokedAgain.RevokedAt)
	}
}

func TestAPIKeysNonOwnerReturns404(t *testing.T) {
	h := newTestServer().Handler()
	alice := registerTestUser(t, h, "alice@example.com")
	bob := registerTestUser(t, h, "bob@example.com")

	proj := createTestProject(t, h, alice.AccessToken, "Alice Private")
	createRec := doJSONRequest(t, h, http.MethodPost, "/projects/"+proj.ID+"/api-keys", map[string]string{
		"name": "Alice Key",
	}, alice.AccessToken)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("alice create key status = %d, body = %s", createRec.Code, createRec.Body.String())
	}
	var created createAPIKeyResponse
	if err := json.Unmarshal(createRec.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode created key: %v", err)
	}

	cases := []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodPost, "/projects/" + proj.ID + "/api-keys", map[string]string{"name": "Bob Key"}},
		{http.MethodGet, "/projects/" + proj.ID + "/api-keys", nil},
		{http.MethodPost, "/projects/" + proj.ID + "/api-keys/" + created.ID + "/revoke", nil},
	}

	for _, tc := range cases {
		rec := doJSONRequest(t, h, tc.method, tc.path, tc.body, bob.AccessToken)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("non-owner %s %s status = %d, want 404 (body=%s)", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}

	// After ownership transfer to Bob, Alice gets 404 and Bob can list/revoke.
	xferRec := doJSONRequest(t, h, http.MethodPost, "/projects/"+proj.ID+"/transfer", map[string]string{
		"new_owner_email": bob.User.Email,
	}, alice.AccessToken)
	if xferRec.Code != http.StatusOK {
		t.Fatalf("transfer status = %d, body = %s", xferRec.Code, xferRec.Body.String())
	}

	if rec := doJSONRequest(t, h, http.MethodGet, "/projects/"+proj.ID+"/api-keys", nil, alice.AccessToken); rec.Code != http.StatusNotFound {
		t.Fatalf("old owner list after transfer status = %d, want 404", rec.Code)
	}
	if rec := doJSONRequest(t, h, http.MethodGet, "/projects/"+proj.ID+"/api-keys", nil, bob.AccessToken); rec.Code != http.StatusOK {
		t.Fatalf("new owner list after transfer status = %d, want 200", rec.Code)
	}
	if rec := doJSONRequest(t, h, http.MethodPost, "/projects/"+proj.ID+"/api-keys/"+created.ID+"/revoke", nil, bob.AccessToken); rec.Code != http.StatusOK {
		t.Fatalf("new owner revoke after transfer status = %d, want 200", rec.Code)
	}
}

func TestRequireAPIKeyMiddleware(t *testing.T) {
	srv := newTestServer()
	h := srv.Handler()
	alice := registerTestUser(t, h, "alice@example.com")
	proj := createTestProject(t, h, alice.AccessToken, "Widget App")

	createRec := doJSONRequest(t, h, http.MethodPost, "/projects/"+proj.ID+"/api-keys", map[string]string{
		"name": "CLI Key",
	}, alice.AccessToken)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create key status = %d, body = %s", createRec.Code, createRec.Body.String())
	}
	var created createAPIKeyResponse
	if err := json.Unmarshal(createRec.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode created key: %v", err)
	}

	protected := srv.RequireAPIKey(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		resolvedProj, ok := ProjectFromContext(r.Context())
		if !ok {
			t.Fatal("ProjectFromContext returned false")
		}
		resolvedKey, ok := APIKeyFromContext(r.Context())
		if !ok {
			t.Fatal("APIKeyFromContext returned false")
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"project_id":   resolvedProj.ID,
			"project_name": resolvedProj.Name,
			"auth_methods": resolvedProj.AuthMethods,
			"key_id":       resolvedKey.ID,
			"last_used_at": resolvedKey.LastUsedAt,
		})
	}))

	// Missing X-API-Key -> 401.
	missingRec := httptest.NewRecorder()
	protected.ServeHTTP(missingRec, httptest.NewRequest(http.MethodGet, "/protected", nil))
	if missingRec.Code != http.StatusUnauthorized {
		t.Fatalf("missing header status = %d, want 401", missingRec.Code)
	}

	// Unknown X-API-Key -> 401.
	badReq := httptest.NewRequest(http.MethodGet, "/protected", nil)
	badReq.Header.Set("X-API-Key", "ak_not_a_real_key")
	badRec := httptest.NewRecorder()
	protected.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusUnauthorized {
		t.Fatalf("unknown key status = %d, want 401", badRec.Code)
	}

	// Valid X-API-Key (with surrounding whitespace) resolves project and sets last_used_at.
	okReq := httptest.NewRequest(http.MethodGet, "/protected", nil)
	okReq.Header.Set("X-API-Key", "  "+created.Key+"  ")
	okRec := httptest.NewRecorder()
	protected.ServeHTTP(okRec, okReq)
	if okRec.Code != http.StatusOK {
		t.Fatalf("valid key status = %d, body = %s", okRec.Code, okRec.Body.String())
	}
	var payload struct {
		ProjectID   string   `json:"project_id"`
		ProjectName string   `json:"project_name"`
		AuthMethods []string `json:"auth_methods"`
		KeyID       string   `json:"key_id"`
		LastUsedAt  *string  `json:"last_used_at"`
	}
	if err := json.Unmarshal(okRec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode protected payload: %v", err)
	}
	if payload.ProjectID != proj.ID || payload.ProjectName != proj.Name || payload.KeyID != created.ID {
		t.Fatalf("unexpected resolved context payload: %+v", payload)
	}
	if !slices.Equal(payload.AuthMethods, proj.AuthMethods) {
		t.Fatalf("resolved auth_methods = %v, want %v", payload.AuthMethods, proj.AuthMethods)
	}
	if payload.LastUsedAt == nil {
		t.Fatal("expected last_used_at to be populated after auth")
	}

	// Listing keys now reflects last_used_at.
	listRec := doJSONRequest(t, h, http.MethodGet, "/projects/"+proj.ID+"/api-keys", nil, alice.AccessToken)
	var listResp apiKeysListResponse
	if err := json.Unmarshal(listRec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("decode list after auth: %v", err)
	}
	if len(listResp.APIKeys) != 1 || listResp.APIKeys[0].LastUsedAt == nil {
		t.Fatalf("expected last_used_at to be persisted in list response, got %+v", listResp.APIKeys)
	}

	// Revoked X-API-Key -> 401.
	revokeRec := doJSONRequest(t, h, http.MethodPost, "/projects/"+proj.ID+"/api-keys/"+created.ID+"/revoke", nil, alice.AccessToken)
	if revokeRec.Code != http.StatusOK {
		t.Fatalf("revoke status = %d, body = %s", revokeRec.Code, revokeRec.Body.String())
	}
	revokedReq := httptest.NewRequest(http.MethodGet, "/protected", nil)
	revokedReq.Header.Set("X-API-Key", created.Key)
	revokedRec := httptest.NewRecorder()
	protected.ServeHTTP(revokedRec, revokedReq)
	if revokedRec.Code != http.StatusUnauthorized {
		t.Fatalf("revoked key status = %d, want 401", revokedRec.Code)
	}
	if !strings.Contains(revokedRec.Body.String(), "api key revoked") {
		t.Fatalf("expected revoked error message, got %s", revokedRec.Body.String())
	}

	// Deleting project cascades removal of its API keys.
	createRec2 := doJSONRequest(t, h, http.MethodPost, "/projects/"+proj.ID+"/api-keys", map[string]string{
		"name": "Cascade Key",
	}, alice.AccessToken)
	var created2 createAPIKeyResponse
	if err := json.Unmarshal(createRec2.Body.Bytes(), &created2); err != nil {
		t.Fatalf("decode second created key: %v", err)
	}
	delRec := doJSONRequest(t, h, http.MethodDelete, "/projects/"+proj.ID, nil, alice.AccessToken)
	if delRec.Code != http.StatusNoContent {
		t.Fatalf("delete project status = %d, want 204", delRec.Code)
	}
	cascadeReq := httptest.NewRequest(http.MethodGet, "/protected", nil)
	cascadeReq.Header.Set("X-API-Key", created2.Key)
	cascadeRec := httptest.NewRecorder()
	protected.ServeHTTP(cascadeRec, cascadeReq)
	if cascadeRec.Code != http.StatusUnauthorized {
		t.Fatalf("key after project delete status = %d, want 401", cascadeRec.Code)
	}
}

func TestAPIKeysMigrationDefinesCascadeAndConstraints(t *testing.T) {
	raw, err := os.ReadFile("../../../migrations/003_api_keys.sql")
	if err != nil {
		t.Fatalf("read migration 003_api_keys.sql: %v", err)
	}
	normalized := strings.Join(strings.Fields(strings.ToUpper(string(raw))), " ")

	checks := []string{
		"PROJECT_ID UUID NOT NULL REFERENCES PROJECTS(ID) ON DELETE CASCADE",
		"NAME TEXT NOT NULL CHECK (BTRIM(NAME) <> '')",
		"KEY_PREFIX TEXT NOT NULL",
		"KEY_LAST4 TEXT NOT NULL",
		"KEY_HASH TEXT NOT NULL UNIQUE",
		"CREATED_AT TIMESTAMPTZ NOT NULL DEFAULT NOW()",
		"LAST_USED_AT TIMESTAMPTZ",
		"REVOKED_AT TIMESTAMPTZ",
		"IDX_API_KEYS_PROJECT_ID",
	}
	for _, want := range checks {
		if !strings.Contains(normalized, want) {
			t.Fatalf("migration 003_api_keys.sql missing %q\nSQL:\n%s", want, string(raw))
		}
	}
}
