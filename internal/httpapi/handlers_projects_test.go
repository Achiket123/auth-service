package httpapi

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Achiket123/auth-service/internal/config"
	"github.com/Achiket123/auth-service/internal/store"
)

func registerTestUser(t *testing.T, h http.Handler, email string) authResponse {
	t.Helper()
	rec := doJSONRequest(t, h, http.MethodPost, "/auth/register", map[string]string{
		"email":    email,
		"password": "password123",
	}, "")
	if rec.Code != http.StatusCreated {
		t.Fatalf("register %s status = %d, body = %s", email, rec.Code, rec.Body.String())
	}
	var resp authResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode register response for %s: %v", email, err)
	}
	return resp
}

func TestAuthMethodsCatalog(t *testing.T) {
	t.Run("google disabled", func(t *testing.T) {
		srv := newTestServer()
		rec := doJSONRequest(t, srv.Handler(), http.MethodGet, "/auth/methods", nil, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /auth/methods status = %d, body = %s", rec.Code, rec.Body.String())
		}
		var resp authMethodsResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode auth methods: %v", err)
		}
		if len(resp.Methods) != 2 {
			t.Fatalf("got %d methods, want 2", len(resp.Methods))
		}
		byID := make(map[string]authMethodInfo, len(resp.Methods))
		for _, m := range resp.Methods {
			if m.Name == "" || m.Description == "" {
				t.Fatalf("method %q missing name or description: %+v", m.ID, m)
			}
			byID[m.ID] = m
		}
		if !byID[store.AuthMethodEmailPassword].Available {
			t.Fatal("expected email_password to be available")
		}
		if byID[store.AuthMethodGoogleOAuth].Available {
			t.Fatal("expected google_oauth to be unavailable when Google config is unset")
		}
	})

	t.Run("google enabled", func(t *testing.T) {
		cfg := &config.Config{
			DatabaseURL:        "postgres://unused",
			JWTSecret:          "test-jwt-secret-key",
			Port:               "8080",
			AccessTokenTTL:     15 * time.Minute,
			RefreshTokenTTL:    30 * 24 * time.Hour,
			GoogleClientID:     "client-id",
			GoogleClientSecret: "client-secret",
			GoogleRedirectURL:  "http://localhost:8080/auth/google/callback",
		}
		srv := NewServer(cfg, newMemoryStore(), slog.New(slog.NewTextHandler(io.Discard, nil)))
		rec := doJSONRequest(t, srv.Handler(), http.MethodGet, "/auth/methods", nil, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /auth/methods status = %d, body = %s", rec.Code, rec.Body.String())
		}
		var resp authMethodsResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode auth methods: %v", err)
		}
		byID := make(map[string]authMethodInfo, len(resp.Methods))
		for _, m := range resp.Methods {
			byID[m.ID] = m
		}
		if !byID[store.AuthMethodEmailPassword].Available {
			t.Fatal("expected email_password to be available")
		}
		if !byID[store.AuthMethodGoogleOAuth].Available {
			t.Fatal("expected google_oauth to be available when Google config is set")
		}
	})
}

func TestProjectsUnauthenticatedReturns401(t *testing.T) {
	h := newTestServer().Handler()
	id := "550e8400-e29b-41d4-a716-446655440000"

	cases := []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodPost, "/projects", map[string]any{"name": "App", "auth_methods": []string{"email_password"}}},
		{http.MethodGet, "/projects", nil},
		{http.MethodGet, "/projects/" + id, nil},
		{http.MethodPatch, "/projects/" + id, map[string]any{"name": "New"}},
		{http.MethodDelete, "/projects/" + id, nil},
		{http.MethodPost, "/projects/" + id + "/transfer", map[string]any{"new_owner_email": "bob@example.com"}},
	}

	for _, tc := range cases {
		rec := doJSONRequest(t, h, tc.method, tc.path, tc.body, "")
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s status = %d, want 401", tc.method, tc.path, rec.Code)
		}
	}
}

func TestProjectsLifecycleAndValidation(t *testing.T) {
	h := newTestServer().Handler()
	alice := registerTestUser(t, h, "alice@example.com")
	bob := registerTestUser(t, h, "bob@example.com")

	// Reject empty, missing, unknown auth methods and empty name.
	badCreates := []map[string]any{
		{"name": "NoMethods"},
		{"name": "EmptyMethods", "auth_methods": []string{}},
		{"name": "UnknownMethod", "auth_methods": []string{"email_password", "magic_link"}},
		{"name": "   ", "auth_methods": []string{"email_password"}},
	}
	for _, payload := range badCreates {
		rec := doJSONRequest(t, h, http.MethodPost, "/projects", payload, alice.AccessToken)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("POST /projects %v status = %d, want 400 (body=%s)", payload, rec.Code, rec.Body.String())
		}
	}

	// Create project for Alice with unsorted duplicate methods.
	createRec := doJSONRequest(t, h, http.MethodPost, "/projects", map[string]any{
		"name":         "Alice App",
		"auth_methods": []string{"google_oauth", "email_password", "google_oauth"},
	}, alice.AccessToken)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("POST /projects status = %d, body = %s", createRec.Code, createRec.Body.String())
	}
	var aliceProj store.Project
	if err := json.Unmarshal(createRec.Body.Bytes(), &aliceProj); err != nil {
		t.Fatalf("decode created project: %v", err)
	}
	if aliceProj.OwnerID != alice.User.ID {
		t.Fatalf("owner_id = %q, want %q", aliceProj.OwnerID, alice.User.ID)
	}
	wantMethods := []string{store.AuthMethodEmailPassword, store.AuthMethodGoogleOAuth}
	if !slices.Equal(aliceProj.AuthMethods, wantMethods) {
		t.Fatalf("auth_methods = %v, want %v", aliceProj.AuthMethods, wantMethods)
	}

	// Create project for Bob.
	bobCreateRec := doJSONRequest(t, h, http.MethodPost, "/projects", map[string]any{
		"name":         "Bob App",
		"auth_methods": []string{"email_password"},
	}, bob.AccessToken)
	if bobCreateRec.Code != http.StatusCreated {
		t.Fatalf("POST /projects (bob) status = %d, body = %s", bobCreateRec.Code, bobCreateRec.Body.String())
	}
	var bobProj store.Project
	if err := json.Unmarshal(bobCreateRec.Body.Bytes(), &bobProj); err != nil {
		t.Fatalf("decode bob project: %v", err)
	}
	if bobProj.OwnerID != bob.User.ID {
		t.Fatalf("bob owner_id = %q, want %q", bobProj.OwnerID, bob.User.ID)
	}

	// GET /projects lists only caller's projects.
	listRec := doJSONRequest(t, h, http.MethodGet, "/projects", nil, alice.AccessToken)
	if listRec.Code != http.StatusOK {
		t.Fatalf("GET /projects status = %d, body = %s", listRec.Code, listRec.Body.String())
	}
	var listResp projectsListResponse
	if err := json.Unmarshal(listRec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("decode project list: %v", err)
	}
	if len(listResp.Projects) != 1 || listResp.Projects[0].ID != aliceProj.ID {
		t.Fatalf("alice list = %+v, want only project %s", listResp.Projects, aliceProj.ID)
	}

	// GET /projects/{id} returns auth_methods.
	getRec := doJSONRequest(t, h, http.MethodGet, "/projects/"+aliceProj.ID, nil, alice.AccessToken)
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET /projects/%s status = %d, body = %s", aliceProj.ID, getRec.Code, getRec.Body.String())
	}
	var got store.Project
	if err := json.Unmarshal(getRec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode project: %v", err)
	}
	if !slices.Equal(got.AuthMethods, wantMethods) {
		t.Fatalf("GET auth_methods = %v, want %v", got.AuthMethods, wantMethods)
	}

	// Invalid UUID returns 404.
	badIDRec := doJSONRequest(t, h, http.MethodGet, "/projects/not-a-uuid", nil, alice.AccessToken)
	if badIDRec.Code != http.StatusNotFound {
		t.Fatalf("GET /projects/not-a-uuid status = %d, want 404", badIDRec.Code)
	}

	// PATCH validation errors.
	badUpdates := []map[string]any{
		{},
		{"auth_methods": []string{}},
		{"auth_methods": []string{"passkey"}},
		{"name": ""},
	}
	for _, payload := range badUpdates {
		rec := doJSONRequest(t, h, http.MethodPatch, "/projects/"+aliceProj.ID, payload, alice.AccessToken)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("PATCH /projects/%s %v status = %d, want 400", aliceProj.ID, payload, rec.Code)
		}
	}

	// PATCH updates name and auth_methods.
	patchRec := doJSONRequest(t, h, http.MethodPatch, "/projects/"+aliceProj.ID, map[string]any{
		"name":         "Alice App v2",
		"auth_methods": []string{"google_oauth"},
	}, alice.AccessToken)
	if patchRec.Code != http.StatusOK {
		t.Fatalf("PATCH status = %d, body = %s", patchRec.Code, patchRec.Body.String())
	}
	var updated store.Project
	if err := json.Unmarshal(patchRec.Body.Bytes(), &updated); err != nil {
		t.Fatalf("decode updated project: %v", err)
	}
	if updated.Name != "Alice App v2" {
		t.Fatalf("updated name = %q, want %q", updated.Name, "Alice App v2")
	}
	if !slices.Equal(updated.AuthMethods, []string{store.AuthMethodGoogleOAuth}) {
		t.Fatalf("updated auth_methods = %v, want [google_oauth]", updated.AuthMethods)
	}

	// PATCH name only preserves auth_methods.
	patchNameRec := doJSONRequest(t, h, http.MethodPatch, "/projects/"+aliceProj.ID, map[string]any{
		"name": "Alice App v3",
	}, alice.AccessToken)
	if patchNameRec.Code != http.StatusOK {
		t.Fatalf("PATCH name-only status = %d, body = %s", patchNameRec.Code, patchNameRec.Body.String())
	}
	var updatedNameOnly store.Project
	if err := json.Unmarshal(patchNameRec.Body.Bytes(), &updatedNameOnly); err != nil {
		t.Fatalf("decode updated name-only project: %v", err)
	}
	if updatedNameOnly.Name != "Alice App v3" || !slices.Equal(updatedNameOnly.AuthMethods, []string{store.AuthMethodGoogleOAuth}) {
		t.Fatalf("unexpected name-only update result: %+v", updatedNameOnly)
	}

	// DELETE removes the project (204) and subsequent GET returns 404.
	delRec := doJSONRequest(t, h, http.MethodDelete, "/projects/"+aliceProj.ID, nil, alice.AccessToken)
	if delRec.Code != http.StatusNoContent {
		t.Fatalf("DELETE status = %d, want 204", delRec.Code)
	}
	afterDelRec := doJSONRequest(t, h, http.MethodGet, "/projects/"+aliceProj.ID, nil, alice.AccessToken)
	if afterDelRec.Code != http.StatusNotFound {
		t.Fatalf("GET after DELETE status = %d, want 404", afterDelRec.Code)
	}
}

func TestProjectsNonOwnerIsolation(t *testing.T) {
	h := newTestServer().Handler()
	alice := registerTestUser(t, h, "alice@example.com")
	bob := registerTestUser(t, h, "bob@example.com")

	createRec := doJSONRequest(t, h, http.MethodPost, "/projects", map[string]any{
		"name":         "Alice Private",
		"auth_methods": []string{"email_password"},
	}, alice.AccessToken)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create status = %d, body = %s", createRec.Code, createRec.Body.String())
	}
	var proj store.Project
	if err := json.Unmarshal(createRec.Body.Bytes(), &proj); err != nil {
		t.Fatalf("decode project: %v", err)
	}

	cases := []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodGet, "/projects/" + proj.ID, nil},
		{http.MethodPatch, "/projects/" + proj.ID, map[string]any{"name": "Hijacked"}},
		{http.MethodDelete, "/projects/" + proj.ID, nil},
		{http.MethodPost, "/projects/" + proj.ID + "/transfer", map[string]any{"new_owner_email": "bob@example.com"}},
		{http.MethodPost, "/projects/" + proj.ID + "/transfer", map[string]any{"new_owner_email": "nobody@example.com"}},
	}

	for _, tc := range cases {
		rec := doJSONRequest(t, h, tc.method, tc.path, tc.body, bob.AccessToken)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("non-owner %s %s status = %d, want 404 (body=%s)", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}
}

func TestProjectTransfer(t *testing.T) {
	h := newTestServer().Handler()
	alice := registerTestUser(t, h, "alice@example.com")
	bob := registerTestUser(t, h, "bob@example.com")

	createRec := doJSONRequest(t, h, http.MethodPost, "/projects", map[string]any{
		"name":         "Transfer Me",
		"auth_methods": []string{"email_password", "google_oauth"},
	}, alice.AccessToken)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create status = %d, body = %s", createRec.Code, createRec.Body.String())
	}
	var proj store.Project
	if err := json.Unmarshal(createRec.Body.Bytes(), &proj); err != nil {
		t.Fatalf("decode project: %v", err)
	}

	// Transfer to nonexistent user fails.
	missingRec := doJSONRequest(t, h, http.MethodPost, "/projects/"+proj.ID+"/transfer", map[string]any{
		"new_owner_email": "missing@example.com",
	}, alice.AccessToken)
	if missingRec.Code != http.StatusNotFound {
		t.Fatalf("transfer to missing user status = %d, want 404", missingRec.Code)
	}

	// Transfer to self fails.
	selfRec := doJSONRequest(t, h, http.MethodPost, "/projects/"+proj.ID+"/transfer", map[string]any{
		"new_owner_email": "alice@example.com",
	}, alice.AccessToken)
	if selfRec.Code != http.StatusBadRequest {
		t.Fatalf("transfer to self status = %d, want 400", selfRec.Code)
	}

	// Transfer to Bob succeeds (case-insensitive normalized email).
	xferRec := doJSONRequest(t, h, http.MethodPost, "/projects/"+proj.ID+"/transfer", map[string]any{
		"new_owner_email": "  BOB@Example.com ",
	}, alice.AccessToken)
	if xferRec.Code != http.StatusOK {
		t.Fatalf("transfer status = %d, body = %s", xferRec.Code, xferRec.Body.String())
	}
	var transferred store.Project
	if err := json.Unmarshal(xferRec.Body.Bytes(), &transferred); err != nil {
		t.Fatalf("decode transferred project: %v", err)
	}
	if transferred.OwnerID != bob.User.ID {
		t.Fatalf("transferred owner_id = %q, want %q", transferred.OwnerID, bob.User.ID)
	}
	wantMethods := []string{store.AuthMethodEmailPassword, store.AuthMethodGoogleOAuth}
	if !slices.Equal(transferred.AuthMethods, wantMethods) {
		t.Fatalf("transferred auth_methods = %v, want %v", transferred.AuthMethods, wantMethods)
	}

	// Old owner (Alice) no longer has access or sees it in her list.
	if rec := doJSONRequest(t, h, http.MethodGet, "/projects/"+proj.ID, nil, alice.AccessToken); rec.Code != http.StatusNotFound {
		t.Fatalf("alice GET after transfer status = %d, want 404", rec.Code)
	}
	aliceListRec := doJSONRequest(t, h, http.MethodGet, "/projects", nil, alice.AccessToken)
	var aliceList projectsListResponse
	if err := json.Unmarshal(aliceListRec.Body.Bytes(), &aliceList); err != nil {
		t.Fatalf("decode alice list: %v", err)
	}
	if len(aliceList.Projects) != 0 {
		t.Fatalf("alice list after transfer = %+v, want empty", aliceList.Projects)
	}

	// New owner (Bob) now has full access and sees it in his list.
	bobGetRec := doJSONRequest(t, h, http.MethodGet, "/projects/"+proj.ID, nil, bob.AccessToken)
	if bobGetRec.Code != http.StatusOK {
		t.Fatalf("bob GET after transfer status = %d, want 200", bobGetRec.Code)
	}
	bobListRec := doJSONRequest(t, h, http.MethodGet, "/projects", nil, bob.AccessToken)
	var bobList projectsListResponse
	if err := json.Unmarshal(bobListRec.Body.Bytes(), &bobList); err != nil {
		t.Fatalf("decode bob list: %v", err)
	}
	if len(bobList.Projects) != 1 || bobList.Projects[0].ID != proj.ID {
		t.Fatalf("bob list after transfer = %+v, want project %s", bobList.Projects, proj.ID)
	}
	bobDelRec := doJSONRequest(t, h, http.MethodDelete, "/projects/"+proj.ID, nil, bob.AccessToken)
	if bobDelRec.Code != http.StatusNoContent {
		t.Fatalf("bob DELETE after transfer status = %d, want 204", bobDelRec.Code)
	}
}

func TestProjectsMigrationDefinesCascadeAndConstraints(t *testing.T) {
	raw, err := os.ReadFile("../../migrations/002_projects.sql")
	if err != nil {
		t.Fatalf("read migration 002_projects.sql: %v", err)
	}
	normalized := strings.Join(strings.Fields(strings.ToUpper(string(raw))), " ")

	checks := []string{
		"OWNER_ID UUID NOT NULL REFERENCES USERS(ID) ON DELETE CASCADE",
		"IDX_PROJECTS_OWNER_ID",
		"PROJECT_ID UUID NOT NULL REFERENCES PROJECTS(ID) ON DELETE CASCADE",
		"PRIMARY KEY (PROJECT_ID, METHOD)",
		"'EMAIL_PASSWORD'",
		"'GOOGLE_OAUTH'",
	}
	for _, want := range checks {
		if !strings.Contains(normalized, want) {
			t.Fatalf("migration 002_projects.sql missing %q\nSQL:\n%s", want, string(raw))
		}
	}
}
