package application

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/Achiket123/auth-service/internal/domain"
)

// AuthResult contains the issued session token pair and authenticated user.
type AuthResult struct {
	AccessToken  string
	RefreshToken string
	TokenType    string
	ExpiresIn    int64
	User         *domain.User
	// MFARequired is true when the first factor succeeded but no session was
	// issued yet: the client must complete POST /auth/login/mfa with
	// MFAChallengeToken and a TOTP or recovery code.
	MFARequired       bool
	MFAChallengeToken string
	MFAExpiresIn      int64
}

// AuthServiceDeps groups the ports and lifetimes required by AuthService.
type AuthServiceDeps struct {
	Users                UserRepository
	Tokens               RefreshTokenRepository
	AuthTokens           AuthTokenRepository
	Mailer               Mailer
	Hasher               PasswordHasher
	AccessTokens         AccessTokenService
	TokenGen             RefreshTokenGenerator
	IDGen                IDGenerator
	Google               GoogleOAuthClient
	Audit                AuditRepository
	MFA                  MFARepository
	TOTP                 TOTPService
	AccessTokenTTL       time.Duration
	RefreshTokenTTL      time.Duration
	VerificationTokenTTL time.Duration
	PasswordResetTTL     time.Duration
	MFAChallengeTTL      time.Duration
	AppBaseURL           string
}

// AuthService implements authentication and session use cases.
type AuthService struct {
	users                UserRepository
	tokens               RefreshTokenRepository
	authTokens           AuthTokenRepository
	mailer               Mailer
	hasher               PasswordHasher
	accessTokens         AccessTokenService
	tokenGen             RefreshTokenGenerator
	idGen                IDGenerator
	google               GoogleOAuthClient
	audit                auditRecorder
	mfa                  MFARepository
	totp                 TOTPService
	accessTokenTTL       time.Duration
	refreshTokenTTL      time.Duration
	verificationTokenTTL time.Duration
	passwordResetTTL     time.Duration
	mfaChallengeTTL      time.Duration
	appBaseURL           string
}

// NewAuthService constructs an AuthService from its port dependencies.
func NewAuthService(deps AuthServiceDeps) *AuthService {
	verificationTTL := deps.VerificationTokenTTL
	if verificationTTL <= 0 {
		verificationTTL = domain.EmailVerificationTokenTTL
	}
	resetTTL := deps.PasswordResetTTL
	if resetTTL <= 0 {
		resetTTL = domain.PasswordResetTokenTTL
	}
	mfaTTL := deps.MFAChallengeTTL
	if mfaTTL <= 0 {
		mfaTTL = domain.MFAChallengeTTL
	}
	return &AuthService{
		users:                deps.Users,
		tokens:               deps.Tokens,
		authTokens:           deps.AuthTokens,
		mailer:               deps.Mailer,
		hasher:               deps.Hasher,
		accessTokens:         deps.AccessTokens,
		tokenGen:             deps.TokenGen,
		idGen:                deps.IDGen,
		google:               deps.Google,
		audit:                auditRecorder{audit: deps.Audit},
		mfa:                  deps.MFA,
		totp:                 deps.TOTP,
		accessTokenTTL:       deps.AccessTokenTTL,
		refreshTokenTTL:      deps.RefreshTokenTTL,
		verificationTokenTTL: verificationTTL,
		passwordResetTTL:     resetTTL,
		mfaChallengeTTL:      mfaTTL,
		appBaseURL:           strings.TrimRight(strings.TrimSpace(deps.AppBaseURL), "/"),
	}
}

// Register creates a local user account, issues a verification token via the mailer,
// and returns an initial session.
func (s *AuthService) Register(ctx context.Context, rawEmail, password string, meta domain.SessionMetadata) (*AuthResult, error) {
	email, err := domain.ValidateEmail(rawEmail)
	if err != nil {
		return nil, err
	}
	if err := domain.ValidatePassword(password); err != nil {
		return nil, err
	}

	hash, err := s.hasher.Hash(password)
	if err != nil {
		return nil, fmt.Errorf("hash password: %w", err)
	}

	user, err := s.users.CreateUser(ctx, email, hash)
	if err != nil {
		return nil, err
	}

	if err := s.issueAndSendVerificationToken(ctx, user); err != nil {
		return nil, err
	}

	result, err := s.issueSession(ctx, user, meta)
	if err != nil {
		return nil, err
	}
	s.audit.recordForUser(ctx, user, domain.AuditEventUserRegistered, meta,
		map[string]string{"provider": "local", "method": domain.AuthMethodEmailPassword})
	return result, nil
}

// VerifyEmail consumes a single-use email verification token and marks the user's email verified.
func (s *AuthService) VerifyEmail(ctx context.Context, rawToken string, meta domain.SessionMetadata) (*domain.User, error) {
	token := strings.TrimSpace(rawToken)
	if token == "" {
		return nil, domain.ErrTokenRequired
	}
	user, err := s.authTokens.ConsumeVerificationToken(ctx, s.tokenGen.Hash(token), time.Now().UTC())
	if err != nil {
		return nil, err
	}
	s.audit.recordForUser(ctx, user, domain.AuditEventEmailVerified, meta, nil)
	return user, nil
}

// ResendVerification issues and sends a fresh verification token if the account exists
// and has not yet been verified. Returns nil without side effects for unknown or
// already-verified accounts to prevent account enumeration.
func (s *AuthService) ResendVerification(ctx context.Context, rawEmail string, meta domain.SessionMetadata) error {
	email, err := domain.ValidateEmail(rawEmail)
	if err != nil {
		return err
	}

	user, err := s.users.GetUserByEmail(ctx, email)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return nil
		}
		return err
	}
	if user.EmailVerifiedAt != nil {
		return nil
	}

	if err := s.issueAndSendVerificationToken(ctx, user); err != nil {
		return err
	}
	s.audit.recordForUser(ctx, user, domain.AuditEventVerificationEmailResent, meta, nil)
	return nil
}

// ForgotPassword issues and sends a password reset token if a local account exists
// for the given email. Returns nil without side effects for unknown or OAuth-only
// accounts to prevent account enumeration.
func (s *AuthService) ForgotPassword(ctx context.Context, rawEmail string, meta domain.SessionMetadata) error {
	email, err := domain.ValidateEmail(rawEmail)
	if err != nil {
		return err
	}

	user, err := s.users.GetUserByEmail(ctx, email)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return nil
		}
		return err
	}
	if user.PasswordHash == nil {
		return nil
	}

	if err := s.issueAndSendPasswordResetToken(ctx, user); err != nil {
		return err
	}
	s.audit.recordForUser(ctx, user, domain.AuditEventPasswordResetRequested, meta, nil)
	return nil
}

// ResetPassword validates the new password policy, hashes it with the configured hasher,
// atomically consumes the reset token, updates the password, and revokes all existing
// refresh tokens for the user.
func (s *AuthService) ResetPassword(ctx context.Context, rawToken, newPassword string, meta domain.SessionMetadata) error {
	token := strings.TrimSpace(rawToken)
	if token == "" {
		return domain.ErrTokenRequired
	}
	if err := domain.ValidatePassword(newPassword); err != nil {
		return err
	}

	newHash, err := s.hasher.Hash(newPassword)
	if err != nil {
		return fmt.Errorf("hash password: %w", err)
	}

	userID, err := s.authTokens.ConsumePasswordResetToken(ctx, s.tokenGen.Hash(token), newHash, time.Now().UTC())
	if err != nil {
		return err
	}
	s.audit.record(ctx, &domain.AuditEvent{
		UserID:    userID,
		EventType: domain.AuditEventPasswordResetCompleted,
		IPAddress: meta.IPAddress,
		UserAgent: meta.UserAgent,
	})
	return nil
}

// Login authenticates a local user by email and password and issues a session.
func (s *AuthService) Login(ctx context.Context, rawEmail, password string, meta domain.SessionMetadata) (*AuthResult, error) {
	email, err := domain.ValidateEmail(rawEmail)
	if err != nil || password == "" {
		return nil, domain.ErrEmailAndPasswordRequired
	}

	user, err := s.users.GetUserByEmail(ctx, email)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			// Recorded without a user ID: the attempt is visible to no
			// account's audit log, and the response stays generic.
			s.audit.record(ctx, &domain.AuditEvent{
				Email:     email,
				EventType: domain.AuditEventLoginFailed,
				IPAddress: meta.IPAddress,
				UserAgent: meta.UserAgent,
				Metadata:  map[string]string{"provider": "local", "reason": "unknown_account"},
			})
			return nil, domain.ErrInvalidCredentials
		}
		return nil, err
	}

	if user.PasswordHash == nil {
		s.audit.recordForUser(ctx, user, domain.AuditEventLoginFailed, meta,
			map[string]string{"provider": "local", "reason": "password_not_set"})
		return nil, domain.ErrInvalidCredentials
	}

	ok, err := s.hasher.Verify(password, *user.PasswordHash)
	if err != nil {
		return nil, fmt.Errorf("verify password: %w", err)
	}
	if !ok {
		s.audit.recordForUser(ctx, user, domain.AuditEventLoginFailed, meta,
			map[string]string{"provider": "local", "reason": "invalid_password"})
		return nil, domain.ErrInvalidCredentials
	}

	return s.completeFirstFactorLogin(ctx, user, "local", domain.AuthMethodEmailPassword, meta)
}

// Refresh rotates a refresh token, updates session metadata when provided, and returns a new token pair and owning user.
func (s *AuthService) Refresh(ctx context.Context, rawRefresh string, meta domain.SessionMetadata) (*AuthResult, error) {
	rawRefresh = strings.TrimSpace(rawRefresh)
	if rawRefresh == "" {
		return nil, domain.ErrRefreshTokenRequired
	}

	newRaw, newHash, err := s.tokenGen.Generate()
	if err != nil {
		return nil, fmt.Errorf("generate refresh token: %w", err)
	}

	oldHash := s.tokenGen.Hash(rawRefresh)
	newExpiresAt := time.Now().Add(s.refreshTokenTTL)
	normalizedMeta := domain.NormalizeSessionMetadata(meta)

	user, familyID, err := s.tokens.RotateRefreshToken(ctx, oldHash, newHash, newExpiresAt, normalizedMeta)
	if err != nil {
		if errors.Is(err, domain.ErrTokenReused) && user != nil {
			s.audit.record(ctx, &domain.AuditEvent{
				UserID:       user.ID,
				Email:        user.Email,
				EventType:    domain.AuditEventRefreshTokenReuseDetected,
				ResourceType: domain.AuditResourceSession,
				ResourceID:   familyID,
				IPAddress:    meta.IPAddress,
				UserAgent:    meta.UserAgent,
			})
		}
		return nil, err
	}

	accessToken, err := s.accessTokens.Issue(user.ID, user.Email, familyID, s.accessTokenTTL)
	if err != nil {
		return nil, fmt.Errorf("issue access token: %w", err)
	}

	return &AuthResult{
		AccessToken:  accessToken,
		RefreshToken: newRaw,
		TokenType:    "Bearer",
		ExpiresIn:    int64(s.accessTokenTTL.Seconds()),
		User:         user,
	}, nil
}

// Logout revokes the supplied refresh token.
func (s *AuthService) Logout(ctx context.Context, rawRefresh string, meta domain.SessionMetadata) error {
	rawRefresh = strings.TrimSpace(rawRefresh)
	if rawRefresh == "" {
		return domain.ErrRefreshTokenRequired
	}

	userID, err := s.tokens.RevokeRefreshToken(ctx, s.tokenGen.Hash(rawRefresh))
	if err != nil {
		return err
	}
	if userID != "" {
		s.audit.record(ctx, &domain.AuditEvent{
			UserID:    userID,
			EventType: domain.AuditEventLogout,
			IPAddress: meta.IPAddress,
			UserAgent: meta.UserAgent,
			Metadata:  map[string]string{"method": "refresh_token"},
		})
	}
	return nil
}

// CurrentUser loads a user profile by ID.
func (s *AuthService) CurrentUser(ctx context.Context, userID string) (*domain.User, error) {
	return s.users.GetUserByID(ctx, userID)
}

// VerifyAccessToken validates an access token and returns its claims.
func (s *AuthService) VerifyAccessToken(tokenStr string) (*AccessClaims, error) {
	return s.accessTokens.Verify(tokenStr)
}

// GoogleEnabled reports whether Google OAuth 2.0 is configured.
func (s *AuthService) GoogleEnabled() bool {
	return s.google != nil
}

// BeginGoogleLogin generates a CSRF state token and returns the Google consent redirect URL.
func (s *AuthService) BeginGoogleLogin() (state string, redirectURL string, err error) {
	if s.google == nil {
		return "", "", domain.ErrGoogleOAuthDisabled
	}

	state, err = s.tokenGen.GenerateRandom()
	if err != nil {
		return "", "", fmt.Errorf("generate oauth state: %w", err)
	}

	return state, s.google.AuthCodeURL(state), nil
}

// CompleteGoogleLogin exchanges an authorization code for a verified Google profile,
// finds or creates the corresponding user, and issues a session.
func (s *AuthService) CompleteGoogleLogin(ctx context.Context, code string, meta domain.SessionMetadata) (*AuthResult, error) {
	if s.google == nil {
		return nil, domain.ErrGoogleOAuthDisabled
	}
	if code == "" {
		return nil, domain.ErrMissingAuthCode
	}

	googleUser, err := s.google.ExchangeAndFetchUser(ctx, code)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", domain.ErrGoogleOAuthFailed, err)
	}

	email, err := domain.ValidateEmail(googleUser.Email)
	if err != nil {
		return nil, domain.ErrGoogleInvalidEmail
	}

	user, err := s.users.FindOrCreateOAuthUser(ctx, email, "google", googleUser.Sub)
	if err != nil {
		return nil, fmt.Errorf("find or create oauth user: %w", err)
	}

	return s.completeFirstFactorLogin(ctx, user, "google", domain.AuthMethodGoogleOAuth, meta)
}

// ListAuthMethods returns the selectable auth method catalog and each method's availability.
func (s *AuthService) ListAuthMethods() []domain.AuthMethodInfo {
	return []domain.AuthMethodInfo{
		{
			ID:          domain.AuthMethodEmailPassword,
			Name:        "Email & Password",
			Description: "Register and sign in with an email address and password.",
			Available:   true,
		},
		{
			ID:          domain.AuthMethodGoogleOAuth,
			Name:        "Google OAuth 2.0",
			Description: "Sign in with a verified Google account via OAuth 2.0.",
			Available:   s.google != nil,
		},
	}
}

func (s *AuthService) issueAndSendVerificationToken(ctx context.Context, user *domain.User) error {
	raw, hash, err := s.tokenGen.Generate()
	if err != nil {
		return fmt.Errorf("generate verification token: %w", err)
	}

	expiresAt := time.Now().UTC().Add(s.verificationTokenTTL)
	if err := s.authTokens.ReplaceAuthToken(ctx, user.ID, domain.TokenTypeEmailVerification, hash, expiresAt); err != nil {
		return fmt.Errorf("store verification token: %w", err)
	}

	link := s.buildActionURL("/auth/verify-email", raw)
	if err := s.mailer.SendVerificationEmail(ctx, user.Email, raw, link); err != nil {
		return fmt.Errorf("send verification email: %w", err)
	}
	return nil
}

func (s *AuthService) issueAndSendPasswordResetToken(ctx context.Context, user *domain.User) error {
	raw, hash, err := s.tokenGen.Generate()
	if err != nil {
		return fmt.Errorf("generate password reset token: %w", err)
	}

	expiresAt := time.Now().UTC().Add(s.passwordResetTTL)
	if err := s.authTokens.ReplaceAuthToken(ctx, user.ID, domain.TokenTypePasswordReset, hash, expiresAt); err != nil {
		return fmt.Errorf("store password reset token: %w", err)
	}

	link := s.buildActionURL("/auth/reset-password", raw)
	if err := s.mailer.SendPasswordResetEmail(ctx, user.Email, raw, link); err != nil {
		return fmt.Errorf("send password reset email: %w", err)
	}
	return nil
}

func (s *AuthService) buildActionURL(path, rawToken string) string {
	base := s.appBaseURL
	if base == "" {
		return path + "?token=" + url.QueryEscape(rawToken)
	}
	return base + path + "?token=" + url.QueryEscape(rawToken)
}

func (s *AuthService) issueSession(ctx context.Context, user *domain.User, meta domain.SessionMetadata) (*AuthResult, error) {
	familyID := s.idGen.NewID()

	accessToken, err := s.accessTokens.Issue(user.ID, user.Email, familyID, s.accessTokenTTL)
	if err != nil {
		return nil, fmt.Errorf("issue access token: %w", err)
	}

	rawRefresh, refreshHash, err := s.tokenGen.Generate()
	if err != nil {
		return nil, fmt.Errorf("generate refresh token: %w", err)
	}

	expiresAt := time.Now().Add(s.refreshTokenTTL)
	normalizedMeta := domain.NormalizeSessionMetadata(meta)
	if err := s.tokens.CreateRefreshToken(ctx, user.ID, refreshHash, familyID, expiresAt, normalizedMeta); err != nil {
		return nil, fmt.Errorf("store refresh token: %w", err)
	}

	return &AuthResult{
		AccessToken:  accessToken,
		RefreshToken: rawRefresh,
		TokenType:    "Bearer",
		ExpiresIn:    int64(s.accessTokenTTL.Seconds()),
		User:         user,
	}, nil
}
