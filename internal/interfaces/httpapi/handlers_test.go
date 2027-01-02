package httpapi

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Achiket123/auth-service/internal/application"
	"github.com/Achiket123/auth-service/internal/domain"
	"github.com/Achiket123/auth-service/internal/infrastructure/security"
	"github.com/google/uuid"
)

type memoryStore struct {
	mu         sync.Mutex
	users      map[string]*domain.User
	byEmail    map[string]*domain.User
	tokens     map[string]*domain.RefreshToken
	authTokens map[string]*domain.AuthToken
	projects   map[string]*domain.Project
	apiKeys    map[string]*domain.APIKey
	audit      []*domain.AuditEvent
	mfa        map[string]*domain.MFAState
	recovery   map[string]map[string]bool // userID -> codeHash -> used
	challenges map[string]*domain.MFAChallenge
}

func newMemoryStore() *memoryStore {
	return &memoryStore{
		users:      make(map[string]*domain.User),
		byEmail:    make(map[string]*domain.User),
		tokens:     make(map[string]*domain.RefreshToken),
		authTokens: make(map[string]*domain.AuthToken),
		projects:   make(map[string]*domain.Project),
		apiKeys:    make(map[string]*domain.APIKey),
		mfa:        make(map[string]*domain.MFAState),
		recovery:   make(map[string]map[string]bool),
		challenges: make(map[string]*domain.MFAChallenge),
	}
}

func (m *memoryStore) Ping(context.Context) error { return nil }

func (m *memoryStore) CreateUser(_ context.Context, email, passwordHash string) (*domain.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.byEmail[email]; exists {
		return nil, domain.ErrDuplicateEmail
	}
	hashCopy := passwordHash
	u := &domain.User{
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

func (m *memoryStore) FindOrCreateOAuthUser(_ context.Context, email, provider, providerID string) (*domain.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if u, exists := m.byEmail[email]; exists {
		return u, nil
	}
	pid := providerID
	u := &domain.User{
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

func (m *memoryStore) GetUserByEmail(_ context.Context, email string) (*domain.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.byEmail[email]
	if !ok {
		return nil, domain.ErrNotFound
	}
	return u, nil
}

func (m *memoryStore) GetUserByID(_ context.Context, id string) (*domain.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[id]
	if !ok {
		return nil, domain.ErrNotFound
	}
	return u, nil
}

func (m *memoryStore) CreateRefreshToken(_ context.Context, userID, tokenHash, familyID string, expiresAt time.Time, meta domain.SessionMetadata) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	var ua, ip *string
	if meta.UserAgent != "" {
		v := meta.UserAgent
		ua = &v
	}
	if meta.IPAddress != "" {
		v := meta.IPAddress
		ip = &v
	}
	lastUsed := now
	m.tokens[tokenHash] = &domain.RefreshToken{
		ID:               uuid.NewString(),
		UserID:           userID,
		TokenHash:        tokenHash,
		FamilyID:         familyID,
		UserAgent:        ua,
		IPAddress:        ip,
		ExpiresAt:        expiresAt,
		LastUsedAt:       &lastUsed,
		SessionCreatedAt: now,
		CreatedAt:        now,
	}
	return nil
}

func (m *memoryStore) RotateRefreshToken(_ context.Context, oldTokenHash, newTokenHash string, newExpiresAt time.Time, meta domain.SessionMetadata) (*domain.User, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	tok, ok := m.tokens[oldTokenHash]
	if !ok {
		return nil, "", domain.ErrNotFound
	}
	if tok.RevokedAt != nil {
		now := time.Now().UTC()
		for _, t := range m.tokens {
			if t.FamilyID == tok.FamilyID && t.RevokedAt == nil {
				t.RevokedAt = &now
			}
		}
		return &domain.User{ID: tok.UserID}, tok.FamilyID, domain.ErrTokenReused
	}
	if !tok.ExpiresAt.After(time.Now()) {
		return nil, "", domain.ErrTokenExpired
	}
	now := time.Now().UTC()
	tok.RevokedAt = &now
	nextUA := tok.UserAgent
	if meta.UserAgent != "" {
		v := meta.UserAgent
		nextUA = &v
	}
	nextIP := tok.IPAddress
	if meta.IPAddress != "" {
		v := meta.IPAddress
		nextIP = &v
	}
	lastUsed := now
	m.tokens[newTokenHash] = &domain.RefreshToken{
		ID:               uuid.NewString(),
		UserID:           tok.UserID,
		TokenHash:        newTokenHash,
		FamilyID:         tok.FamilyID,
		UserAgent:        nextUA,
		IPAddress:        nextIP,
		ExpiresAt:        newExpiresAt,
		LastUsedAt:       &lastUsed,
		SessionCreatedAt: tok.SessionCreatedAt,
		CreatedAt:        now,
	}
	u, ok := m.users[tok.UserID]
	if !ok {
		return nil, "", domain.ErrNotFound
	}
	return u, tok.FamilyID, nil
}

func (m *memoryStore) RevokeRefreshToken(_ context.Context, tokenHash string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if tok, ok := m.tokens[tokenHash]; ok && tok.RevokedAt == nil {
		now := time.Now().UTC()
		tok.RevokedAt = &now
		return tok.UserID, nil
	}
	return "", nil
}

func (m *memoryStore) RecordAuditEvent(_ context.Context, event *domain.AuditEvent) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *event
	if cp.ID == "" {
		cp.ID = uuid.NewString()
	}
	if cp.CreatedAt.IsZero() {
		cp.CreatedAt = time.Now().UTC()
	}
	if cp.Metadata == nil {
		cp.Metadata = map[string]string{}
	}
	m.audit = append(m.audit, &cp)
	return nil
}

func (m *memoryStore) ListAuditEventsByUser(_ context.Context, userID string, limit int) ([]*domain.AuditEvent, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*domain.AuditEvent, 0)
	for i := len(m.audit) - 1; i >= 0 && len(out) < limit; i-- {
		if m.audit[i].UserID == userID {
			cp := *m.audit[i]
			out = append(out, &cp)
		}
	}
	return out, nil
}

func (m *memoryStore) ListActiveSessions(_ context.Context, userID string, now time.Time) ([]*domain.Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	byFamily := make(map[string]*domain.RefreshToken)
	for _, tok := range m.tokens {
		if tok.UserID != userID || tok.RevokedAt != nil || !tok.ExpiresAt.After(now) {
			continue
		}
		if prev, exists := byFamily[tok.FamilyID]; !exists || tok.CreatedAt.After(prev.CreatedAt) {
			byFamily[tok.FamilyID] = tok
		}
	}
	out := make([]*domain.Session, 0, len(byFamily))
	for _, tok := range byFamily {
		sess := &domain.Session{
			ID:        tok.FamilyID,
			UserID:    tok.UserID,
			CreatedAt: tok.SessionCreatedAt,
			ExpiresAt: tok.ExpiresAt,
		}
		if tok.UserAgent != nil {
			sess.UserAgent = *tok.UserAgent
			sess.Device = domain.ParseDevice(sess.UserAgent)
		}
		if tok.IPAddress != nil {
			sess.IPAddress = *tok.IPAddress
		}
		if tok.LastUsedAt != nil {
			t := *tok.LastUsedAt
			sess.LastUsedAt = &t
		}
		out = append(out, sess)
	}
	slices.SortFunc(out, func(a, b *domain.Session) int {
		at := a.CreatedAt
		if a.LastUsedAt != nil {
			at = *a.LastUsedAt
		}
		bt := b.CreatedAt
		if b.LastUsedAt != nil {
			bt = *b.LastUsedAt
		}
		if at.After(bt) {
			return -1
		}
		if at.Before(bt) {
			return 1
		}
		if a.CreatedAt.After(b.CreatedAt) {
			return -1
		}
		if a.CreatedAt.Before(b.CreatedAt) {
			return 1
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out, nil
}

func (m *memoryStore) RevokeSessionByID(_ context.Context, sessionID, userID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	var revoked int
	for _, tok := range m.tokens {
		if tok.FamilyID == sessionID && tok.UserID == userID && tok.RevokedAt == nil && tok.ExpiresAt.After(now) {
			t := now
			tok.RevokedAt = &t
			revoked++
		}
	}
	if revoked == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func (m *memoryStore) RevokeOtherSessions(_ context.Context, userID, currentSessionID string) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	activeFamilies := make(map[string]struct{})
	for _, tok := range m.tokens {
		if tok.UserID == userID && tok.FamilyID != currentSessionID && tok.RevokedAt == nil {
			if tok.ExpiresAt.After(now) {
				activeFamilies[tok.FamilyID] = struct{}{}
			}
			t := now
			tok.RevokedAt = &t
		}
	}
	return int64(len(activeFamilies)), nil
}

func (m *memoryStore) ReplaceAuthToken(_ context.Context, userID, tokenType, tokenHash string, expiresAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	for _, tok := range m.authTokens {
		if tok.UserID == userID && tok.TokenType == tokenType && tok.UsedAt == nil {
			t := now
			tok.UsedAt = &t
		}
	}
	m.authTokens[tokenHash] = &domain.AuthToken{
		ID:        uuid.NewString(),
		UserID:    userID,
		TokenType: tokenType,
		TokenHash: tokenHash,
		ExpiresAt: expiresAt,
		CreatedAt: now,
	}
	return nil
}

func (m *memoryStore) ConsumeVerificationToken(_ context.Context, tokenHash string, now time.Time) (*domain.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	tok, ok := m.authTokens[tokenHash]
	if !ok || tok.TokenType != domain.TokenTypeEmailVerification || tok.UsedAt != nil || !tok.ExpiresAt.After(now) {
		return nil, domain.ErrInvalidOrExpiredToken
	}
	u, ok := m.users[tok.UserID]
	if !ok {
		return nil, domain.ErrInvalidOrExpiredToken
	}
	t := now.UTC()
	tok.UsedAt = &t
	if u.EmailVerifiedAt == nil {
		vt := t
		u.EmailVerifiedAt = &vt
	}
	cp := *u
	return &cp, nil
}

func (m *memoryStore) ConsumePasswordResetToken(_ context.Context, tokenHash, newPasswordHash string, now time.Time) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	tok, ok := m.authTokens[tokenHash]
	if !ok || tok.TokenType != domain.TokenTypePasswordReset || tok.UsedAt != nil || !tok.ExpiresAt.After(now) {
		return "", domain.ErrInvalidOrExpiredToken
	}
	u, ok := m.users[tok.UserID]
	if !ok {
		return "", domain.ErrInvalidOrExpiredToken
	}
	t := now.UTC()
	tok.UsedAt = &t
	hashCopy := newPasswordHash
	u.PasswordHash = &hashCopy
	for _, rt := range m.tokens {
		if rt.UserID == u.ID && rt.RevokedAt == nil {
			rtCopy := t
			rt.RevokedAt = &rtCopy
		}
	}
	return u.ID, nil
}

func (m *memoryStore) CreateProject(_ context.Context, ownerID, name string, authMethods []string) (*domain.Project, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(authMethods) == 0 {
		return nil, domain.ErrAuthMethodRequired
	}
	if _, ok := m.users[ownerID]; !ok {
		return nil, domain.ErrOwnerNotFound
	}
	methods := slices.Clone(authMethods)
	slices.Sort(methods)
	now := time.Now().UTC()
	p := &domain.Project{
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

func (m *memoryStore) ListProjectsByOwner(_ context.Context, ownerID string) ([]*domain.Project, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*domain.Project, 0)
	for _, p := range m.projects {
		if p.OwnerID == ownerID {
			out = append(out, cloneProject(p))
		}
	}
	return out, nil
}

func (m *memoryStore) GetProjectByOwner(_ context.Context, projectID, ownerID string) (*domain.Project, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.projects[projectID]
	if !ok || p.OwnerID != ownerID {
		return nil, domain.ErrNotFound
	}
	return cloneProject(p), nil
}

func (m *memoryStore) UpdateProject(_ context.Context, projectID, ownerID string, name *string, authMethods []string) (*domain.Project, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if authMethods != nil && len(authMethods) == 0 {
		return nil, domain.ErrAuthMethodRequired
	}
	p, ok := m.projects[projectID]
	if !ok || p.OwnerID != ownerID {
		return nil, domain.ErrNotFound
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
		return domain.ErrNotFound
	}
	delete(m.projects, projectID)
	for id, k := range m.apiKeys {
		if k.ProjectID == projectID {
			delete(m.apiKeys, id)
		}
	}
	return nil
}

func (m *memoryStore) TransferProject(_ context.Context, projectID, currentOwnerID, newOwnerEmail string) (*domain.Project, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.projects[projectID]
	if !ok || p.OwnerID != currentOwnerID {
		return nil, domain.ErrNotFound
	}
	newOwner, ok := m.byEmail[newOwnerEmail]
	if !ok {
		return nil, domain.ErrTargetOwnerNotFound
	}
	if newOwner.ID == currentOwnerID {
		return nil, domain.ErrSelfTransfer
	}
	p.OwnerID = newOwner.ID
	p.UpdatedAt = time.Now().UTC()
	return cloneProject(p), nil
}

func cloneProject(p *domain.Project) *domain.Project {
	cp := *p
	cp.AuthMethods = slices.Clone(p.AuthMethods)
	return &cp
}

func cloneAPIKey(k *domain.APIKey) *domain.APIKey {
	cp := *k
	if k.LastUsedAt != nil {
		t := *k.LastUsedAt
		cp.LastUsedAt = &t
	}
	if k.RevokedAt != nil {
		t := *k.RevokedAt
		cp.RevokedAt = &t
	}
	return &cp
}

func (m *memoryStore) CreateAPIKey(_ context.Context, projectID, ownerID, name, keyPrefix, keyLast4, keyHash string) (*domain.APIKey, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.projects[projectID]
	if !ok || p.OwnerID != ownerID {
		return nil, domain.ErrNotFound
	}
	k := &domain.APIKey{
		ID:        uuid.NewString(),
		ProjectID: projectID,
		Name:      name,
		KeyPrefix: keyPrefix,
		KeyLast4:  keyLast4,
		KeyHash:   keyHash,
		CreatedAt: time.Now().UTC(),
	}
	m.apiKeys[k.ID] = k
	return cloneAPIKey(k), nil
}

func (m *memoryStore) ListAPIKeysByProjectOwner(_ context.Context, projectID, ownerID string) ([]*domain.APIKey, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.projects[projectID]
	if !ok || p.OwnerID != ownerID {
		return nil, domain.ErrNotFound
	}
	out := make([]*domain.APIKey, 0)
	for _, k := range m.apiKeys {
		if k.ProjectID == projectID {
			out = append(out, cloneAPIKey(k))
		}
	}
	return out, nil
}

func (m *memoryStore) RevokeAPIKey(_ context.Context, projectID, keyID, ownerID string) (*domain.APIKey, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.projects[projectID]
	if !ok || p.OwnerID != ownerID {
		return nil, domain.ErrNotFound
	}
	k, ok := m.apiKeys[keyID]
	if !ok || k.ProjectID != projectID {
		return nil, domain.ErrNotFound
	}
	if k.RevokedAt == nil {
		now := time.Now().UTC()
		k.RevokedAt = &now
	}
	return cloneAPIKey(k), nil
}

func (m *memoryStore) GetAPIKeyAndProjectByHash(_ context.Context, keyHash string) (*domain.APIKey, *domain.Project, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, k := range m.apiKeys {
		if k.KeyHash == keyHash {
			p, ok := m.projects[k.ProjectID]
			if !ok {
				return nil, nil, domain.ErrNotFound
			}
			return cloneAPIKey(k), cloneProject(p), nil
		}
	}
	return nil, nil, domain.ErrNotFound
}

func (m *memoryStore) TouchAPIKeyLastUsed(_ context.Context, keyID string, usedAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k, ok := m.apiKeys[keyID]
	if !ok || k.RevokedAt != nil {
		return domain.ErrAPIKeyRevoked
	}
	t := usedAt.UTC()
	k.LastUsedAt = &t
	return nil
}

type fakeAPIKeyGen struct{}

func (f fakeAPIKeyGen) Generate() (raw, prefix, last4, hash string, err error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", "", "", "", err
	}
	raw = domain.APIKeyPrefix + base64.RawURLEncoding.EncodeToString(buf)
	prefix = raw[:len(domain.APIKeyPrefix)+8]
	last4 = raw[len(raw)-4:]
	return raw, prefix, last4, f.Hash(raw), nil
}

func (fakeAPIKeyGen) Hash(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

type fakePasswordHasher struct{}

func (fakePasswordHasher) Hash(password string) (string, error) {
	return "fake:" + password, nil
}

func (fakePasswordHasher) Verify(password, encodedHash string) (bool, error) {
	expected := "fake:" + password
	return subtle.ConstantTimeCompare([]byte(expected), []byte(encodedHash)) == 1, nil
}

type fakeAccessTokens struct {
	secret []byte
}

func (f fakeAccessTokens) Issue(userID, email, sessionID string, ttl time.Duration) (string, error) {
	now := time.Now().UTC()
	claims := application.AccessClaims{
		Subject:   userID,
		Email:     email,
		SessionID: sessionID,
		ID:        uuid.NewString(),
		IssuedAt:  now,
		ExpiresAt: now.Add(ttl),
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	encoded := base64.RawURLEncoding.EncodeToString(payload)
	sig := f.sign(encoded)
	return encoded + "." + sig, nil
}

func (f fakeAccessTokens) Verify(tokenStr string) (*application.AccessClaims, error) {
	encoded, sig, ok := strings.Cut(tokenStr, ".")
	if !ok || encoded == "" || sig == "" {
		return nil, errors.New("invalid token")
	}
	expected := f.sign(encoded)
	if subtle.ConstantTimeCompare([]byte(sig), []byte(expected)) != 1 {
		return nil, errors.New("invalid signature")
	}
	payload, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return nil, err
	}
	var claims application.AccessClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, err
	}
	if claims.Subject == "" || !claims.ExpiresAt.After(time.Now()) {
		return nil, errors.New("invalid or expired token")
	}
	return &claims, nil
}

func (f fakeAccessTokens) sign(encoded string) string {
	mac := hmac.New(sha256.New, f.secret)
	mac.Write([]byte(encoded))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

type fakeTokenGen struct{}

func (fakeTokenGen) Generate() (raw string, hash string, err error) {
	raw, err = (fakeTokenGen{}).GenerateRandom()
	if err != nil {
		return "", "", err
	}
	return raw, (fakeTokenGen{}).Hash(raw), nil
}

func (fakeTokenGen) Hash(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func (fakeTokenGen) GenerateRandom() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate random token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

type fakeIDGen struct{}

func (fakeIDGen) NewID() string {
	return uuid.NewString()
}

type fakeGoogleClient struct{}

func (fakeGoogleClient) AuthCodeURL(state string) string {
	return "https://accounts.google.com/o/oauth2/v2/auth?state=" + state
}

func (fakeGoogleClient) ExchangeAndFetchUser(_ context.Context, _ string) (*application.GoogleUser, error) {
	return nil, errors.New("not implemented")
}

type sentEmail struct {
	Kind  string
	To    string
	Token string
	URL   string
}

type fakeMailer struct {
	mu   sync.Mutex
	sent []sentEmail
}

func (f *fakeMailer) SendVerificationEmail(_ context.Context, toEmail, token, verifyURL string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sent = append(f.sent, sentEmail{Kind: domain.TokenTypeEmailVerification, To: toEmail, Token: token, URL: verifyURL})
	return nil
}

func (f *fakeMailer) SendPasswordResetEmail(_ context.Context, toEmail, token, resetURL string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sent = append(f.sent, sentEmail{Kind: domain.TokenTypePasswordReset, To: toEmail, Token: token, URL: resetURL})
	return nil
}

func (f *fakeMailer) messages() []sentEmail {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.sent)
}

func newTestServer() *Server {
	return newTestServerWithGoogle(nil)
}

func newTestServerWithGoogle(google application.GoogleOAuthClient) *Server {
	srv, _ := newTestServerWithStore(google)
	return srv
}

func newTestServerWithStore(google application.GoogleOAuthClient) (*Server, *memoryStore) {
	srv, st, _ := newTestServerWithEmailAuth(google)
	return srv, st
}

func newTestServerWithEmailAuth(google application.GoogleOAuthClient, opts ...ServerOption) (*Server, *memoryStore, *fakeMailer) {
	st := newMemoryStore()
	mail := &fakeMailer{}
	authSvc := application.NewAuthService(application.AuthServiceDeps{
		Users:                st,
		Tokens:               st,
		AuthTokens:           st,
		Mailer:               mail,
		Hasher:               fakePasswordHasher{},
		AccessTokens:         fakeAccessTokens{secret: []byte("test-jwt-secret-key")},
		TokenGen:             fakeTokenGen{},
		IDGen:                fakeIDGen{},
		Google:               google,
		Audit:                st,
		MFA:                  st,
		TOTP:                 security.NewTOTPService(),
		AccessTokenTTL:       15 * time.Minute,
		RefreshTokenTTL:      30 * 24 * time.Hour,
		VerificationTokenTTL: domain.EmailVerificationTokenTTL,
		PasswordResetTTL:     domain.PasswordResetTokenTTL,
		AppBaseURL:           "http://localhost:8080",
	})
	projectSvc := application.NewProjectService(st)
	apiKeySvc := application.NewAPIKeyService(st, fakeAPIKeyGen{}, st)
	sessionSvc := application.NewSessionService(st, st)
	auditSvc := application.NewAuditService(st)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	return NewServer(authSvc, projectSvc, apiKeySvc, sessionSvc, auditSvc, st, logger, opts...), st, mail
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

// --- In-memory MFARepository fake ---

func (m *memoryStore) GetMFAState(_ context.Context, userID string) (*domain.MFAState, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	state, ok := m.mfa[userID]
	if !ok {
		return nil, domain.ErrNotFound
	}
	cp := *state
	left := 0
	for _, used := range m.recovery[userID] {
		if !used {
			left++
		}
	}
	cp.RecoveryCodesLeft = left
	return &cp, nil
}

func (m *memoryStore) SetPendingTOTPSecret(_ context.Context, userID, secret string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	state, ok := m.mfa[userID]
	if ok && state.Enabled() {
		return domain.ErrMFAAlreadyEnabled
	}
	if !ok {
		state = &domain.MFAState{UserID: userID, LastUsedCounter: -1}
		m.mfa[userID] = state
	}
	state.PendingSecret = secret
	return nil
}

func (m *memoryStore) EnableTOTP(_ context.Context, userID, secret string, counter int64, hashes []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	state, ok := m.mfa[userID]
	if !ok || state.PendingSecret != secret || state.Enabled() {
		return domain.ErrMFANoPendingEnrollment
	}
	now := time.Now().UTC()
	state.Secret = secret
	state.PendingSecret = ""
	state.EnabledAt = &now
	state.LastUsedCounter = counter
	m.recovery[userID] = make(map[string]bool, len(hashes))
	for _, h := range hashes {
		m.recovery[userID][h] = false
	}
	return nil
}

func (m *memoryStore) DisableMFA(_ context.Context, userID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.mfa, userID)
	delete(m.recovery, userID)
	for hash, ch := range m.challenges {
		if ch.UserID == userID {
			delete(m.challenges, hash)
		}
	}
	return nil
}

func (m *memoryStore) ClaimTOTPCounter(_ context.Context, userID string, counter int64) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	state, ok := m.mfa[userID]
	if !ok || !state.Enabled() || state.LastUsedCounter >= counter {
		return false, nil
	}
	state.LastUsedCounter = counter
	return true, nil
}

func (m *memoryStore) RecoveryCodeExists(_ context.Context, userID, codeHash string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	used, ok := m.recovery[userID][codeHash]
	return ok && !used, nil
}

func (m *memoryStore) ConsumeRecoveryCode(_ context.Context, userID, codeHash string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	used, ok := m.recovery[userID][codeHash]
	if !ok || used {
		return false, nil
	}
	m.recovery[userID][codeHash] = true
	return true, nil
}

func (m *memoryStore) CreateMFAChallenge(_ context.Context, userID, tokenHash, provider string, expiresAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.challenges[tokenHash] = &domain.MFAChallenge{
		UserID: userID, Provider: provider, ExpiresAt: expiresAt,
	}
	return nil
}

func (m *memoryStore) GetMFAChallenge(_ context.Context, tokenHash string) (*domain.MFAChallenge, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ch, ok := m.challenges[tokenHash]
	if !ok {
		return nil, domain.ErrNotFound
	}
	cp := *ch
	return &cp, nil
}

func (m *memoryStore) RecordMFAChallengeFailure(_ context.Context, tokenHash string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if ch, ok := m.challenges[tokenHash]; ok && ch.UsedAt == nil {
		ch.Attempts++
	}
	return nil
}

func (m *memoryStore) ConsumeMFAChallenge(_ context.Context, tokenHash string, now time.Time) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ch, ok := m.challenges[tokenHash]
	if !ok || ch.UsedAt != nil || !ch.ExpiresAt.After(now) || ch.Attempts >= domain.MFAMaxChallengeAttempts {
		return "", domain.ErrInvalidMFACode
	}
	ch.UsedAt = &now
	return ch.UserID, nil
}
