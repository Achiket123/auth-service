package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/Achiket123/auth-service/internal/config"
	"github.com/Achiket123/auth-service/internal/store"
	"github.com/google/uuid"
)

type memoryStore struct {
	mu       sync.Mutex
	users    map[string]*store.User
	byEmail  map[string]*store.User
	tokens   map[string]*store.RefreshToken
	projects map[string]*store.Project
}

func newMemoryStore() *memoryStore {
	return &memoryStore{
		users:    make(map[string]*store.User),
		byEmail:  make(map[string]*store.User),
		tokens:   make(map[string]*store.RefreshToken),
		projects: make(map[string]*store.Project),
	}
}

func (m *memoryStore) Ping(context.Context) error { return nil }

func (m *memoryStore) CreateUser(_ context.Context, email, passwordHash string) (*store.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.byEmail[email]; exists {
		return nil, store.ErrDuplicateEmail
	}
	hashCopy := passwordHash
	u := &store.User{
		ID:           uuid.NewString(),
		Email:        email,
		PasswordHash: &hashCopy,
		Provider:     "local",
		CreatedAt:    time.Now().UTC(),
	}
	m.users[u.ID] = u
	m.byEmail[email] = u
	return u, nil
}

func (m *memoryStore) FindOrCreateOAuthUser(_ context.Context, email, provider, providerID string) (*store.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if u, exists := m.byEmail[email]; exists {
		return u, nil
	}
	pid := providerID
	u := &store.User{
		ID:         uuid.NewString(),
		Email:      email,
		Provider:   provider,
		ProviderID: &pid,
		CreatedAt:  time.Now().UTC(),
	}
	m.users[u.ID] = u
	m.byEmail[email] = u
	return u, nil
}

func (m *memoryStore) GetUserByEmail(_ context.Context, email string) (*store.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.byEmail[email]
	if !ok {
		return nil, store.ErrNotFound
	}
	return u, nil
}

func (m *memoryStore) GetUserByID(_ context.Context, id string) (*store.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[id]
	if !ok {
		return nil, store.ErrNotFound
	}
	return u, nil
}

func (m *memoryStore) CreateRefreshToken(_ context.Context, userID, tokenHash, familyID string, expiresAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.tokens[tokenHash] = &store.RefreshToken{
		ID:        uuid.NewString(),
		UserID:    userID,
		TokenHash: tokenHash,
		FamilyID:  familyID,
		ExpiresAt: expiresAt,
		CreatedAt: time.Now().UTC(),
	}
	return nil
}

func (m *memoryStore) RotateRefreshToken(_ context.Context, oldTokenHash, newTokenHash string, newExpiresAt time.Time) (*store.User, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	tok, ok := m.tokens[oldTokenHash]
	if !ok {
		return nil, "", store.ErrNotFound
	}
	if tok.RevokedAt != nil {
		now := time.Now().UTC()
		for _, t := range m.tokens {
			if t.FamilyID == tok.FamilyID && t.RevokedAt == nil {
				t.RevokedAt = &now
			}
		}
		return nil, "", store.ErrTokenReused
	}
	if !tok.ExpiresAt.After(time.Now()) {
		return nil, "", store.ErrTokenExpired
	}
	now := time.Now().UTC()
	tok.RevokedAt = &now
	m.tokens[newTokenHash] = &store.RefreshToken{
		ID:        uuid.NewString(),
		UserID:    tok.UserID,
		TokenHash: newTokenHash,
		FamilyID:  tok.FamilyID,
		ExpiresAt: newExpiresAt,
		CreatedAt: now,
	}
	u, ok := m.users[tok.UserID]
	if !ok {
		return nil, "", store.ErrNotFound
	}
	return u, tok.FamilyID, nil
}

func (m *memoryStore) RevokeRefreshToken(_ context.Context, tokenHash string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if tok, ok := m.tokens[tokenHash]; ok && tok.RevokedAt == nil {
		now := time.Now().UTC()
		tok.RevokedAt = &now
	}
	return nil
}

func (m *memoryStore) CreateProject(_ context.Context, ownerID, name string, authMethods []string) (*store.Project, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(authMethods) == 0 {
		return nil, store.ErrAuthMethodRequired
	}
	if _, ok := m.users[ownerID]; !ok {
		return nil, store.ErrOwnerNotFound
	}
	methods := slices.Clone(authMethods)
	slices.Sort(methods)
	now := time.Now().UTC()
	p := &store.Project{
		ID:          uuid.NewString(),
		OwnerID:     ownerID,
		Name:        name,
		AuthMethods: methods,
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	m.projects[p.ID] = p
	return cloneProject(p), nil
}

func (m *memoryStore) ListProjectsByOwner(_ context.Context, ownerID string) ([]*store.Project, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*store.Project, 0)
	for _, p := range m.projects {
		if p.OwnerID == ownerID {
			out = append(out, cloneProject(p))
		}
	}
	return out, nil
}

func (m *memoryStore) GetProjectByOwner(_ context.Context, projectID, ownerID string) (*store.Project, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.projects[projectID]
	if !ok || p.OwnerID != ownerID {
		return nil, store.ErrNotFound
	}
	return cloneProject(p), nil
}

func (m *memoryStore) UpdateProject(_ context.Context, projectID, ownerID string, name *string, authMethods []string) (*store.Project, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if authMethods != nil && len(authMethods) == 0 {
		return nil, store.ErrAuthMethodRequired
	}
	p, ok := m.projects[projectID]
	if !ok || p.OwnerID != ownerID {
		return nil, store.ErrNotFound
	}
	if name != nil {
		p.Name = *name
	}
	if authMethods != nil {
		methods := slices.Clone(authMethods)
		slices.Sort(methods)
		p.AuthMethods = methods
	}
	p.UpdatedAt = time.Now().UTC()
	return cloneProject(p), nil
}

func (m *memoryStore) DeleteProject(_ context.Context, projectID, ownerID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.projects[projectID]
	if !ok || p.OwnerID != ownerID {
		return store.ErrNotFound
	}
	delete(m.projects, projectID)
	return nil
}

func (m *memoryStore) TransferProject(_ context.Context, projectID, currentOwnerID, newOwnerEmail string) (*store.Project, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.projects[projectID]
	if !ok || p.OwnerID != currentOwnerID {
		return nil, store.ErrNotFound
	}
	newOwner, ok := m.byEmail[newOwnerEmail]
	if !ok {
		return nil, store.ErrTargetOwnerNotFound
	}
	if newOwner.ID == currentOwnerID {
		return nil, store.ErrSelfTransfer
	}
	p.OwnerID = newOwner.ID
	p.UpdatedAt = time.Now().UTC()
	return cloneProject(p), nil
}

func cloneProject(p *store.Project) *store.Project {
	cp := *p
	cp.AuthMethods = slices.Clone(p.AuthMethods)
	return &cp
}

func newTestServer() *Server {
	cfg := &config.Config{
		DatabaseURL:     "postgres://unused",
		JWTSecret:       "test-jwt-secret-key",
		Port:            "8080",
		AccessTokenTTL:  15 * time.Minute,
		RefreshTokenTTL: 30 * 24 * time.Hour,
		Argon2: config.Argon2Params{
			Memory:      16 * 1024,
			Iterations:  1,
			Parallelism: 1,
			SaltLength:  16,
			KeyLength:   32,
		},
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	return NewServer(cfg, newMemoryStore(), logger)
}

func doJSONRequest(t *testing.T, h http.Handler, method, path string, body any, bearer string) *httptest.ResponseRecorder {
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
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestAuthLifecycleAndReuseDetection(t *testing.T) {
	srv := newTestServer()
	h := srv.Handler()

	// Register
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

	// Duplicate email returns 409
	dupRec := doJSONRequest(t, h, http.MethodPost, "/auth/register", map[string]string{
		"email":    "alice@example.com",
		"password": "password123",
	}, "")
	if dupRec.Code != http.StatusConflict {
		t.Fatalf("duplicate register status = %d, want 409", dupRec.Code)
	}

	// /me with access token
	meRec := doJSONRequest(t, h, http.MethodGet, "/me", nil, regResp.AccessToken)
	if meRec.Code != http.StatusOK {
		t.Fatalf("GET /me status = %d, body = %s", meRec.Code, meRec.Body.String())
	}

	// Refresh rotates token
	refRec := doJSONRequest(t, h, http.MethodPost, "/auth/refresh", map[string]string{
		"refresh_token": regResp.RefreshToken,
	}, "")
	if refRec.Code != http.StatusOK {
		t.Fatalf("refresh status = %d, body = %s", refRec.Code, refRec.Body.String())
	}
	var refResp authResponse
	if err := json.Unmarshal(refRec.Body.Bytes(), &refResp); err != nil {
		t.Fatalf("decode refresh response: %v", err)
	}
	if refResp.RefreshToken == regResp.RefreshToken {
		t.Fatal("expected rotated refresh token to differ from original")
	}

	// Reusing old refresh token triggers 401 and revokes entire family
	reuseRec := doJSONRequest(t, h, http.MethodPost, "/auth/refresh", map[string]string{
		"refresh_token": regResp.RefreshToken,
	}, "")
	if reuseRec.Code != http.StatusUnauthorized {
		t.Fatalf("reuse status = %d, want 401", reuseRec.Code)
	}

	// Current rotated token from the same family must now also be revoked
	familyRevokedRec := doJSONRequest(t, h, http.MethodPost, "/auth/refresh", map[string]string{
		"refresh_token": refResp.RefreshToken,
	}, "")
	if familyRevokedRec.Code != http.StatusUnauthorized {
		t.Fatalf("family token after reuse status = %d, want 401", familyRevokedRec.Code)
	}

	// Wrong credentials return generic 401
	badLogin := doJSONRequest(t, h, http.MethodPost, "/auth/login", map[string]string{
		"email":    "alice@example.com",
		"password": "wrong-password",
	}, "")
	if badLogin.Code != http.StatusUnauthorized {
		t.Fatalf("bad login status = %d, want 401", badLogin.Code)
	}

	// Valid login + logout
	loginRec := doJSONRequest(t, h, http.MethodPost, "/auth/login", map[string]string{
		"email":    "alice@example.com",
		"password": "password123",
	}, "")
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login status = %d, want 200", loginRec.Code)
	}
	var loginResp authResponse
	if err := json.Unmarshal(loginRec.Body.Bytes(), &loginResp); err != nil {
		t.Fatalf("decode login response: %v", err)
	}

	logoutRec := doJSONRequest(t, h, http.MethodPost, "/auth/logout", map[string]string{
		"refresh_token": loginResp.RefreshToken,
	}, "")
	if logoutRec.Code != http.StatusOK {
		t.Fatalf("logout status = %d, want 200", logoutRec.Code)
	}
}

func TestGoogleOAuthDisabledReturns501(t *testing.T) {
	srv := newTestServer()
	h := srv.Handler()

	for _, path := range []string{"/auth/google", "/auth/google/callback"} {
		rec := doJSONRequest(t, h, http.MethodGet, path, nil, "")
		if rec.Code != http.StatusNotImplemented {
			t.Fatalf("GET %s status = %d, want 501", path, rec.Code)
		}
	}
}
