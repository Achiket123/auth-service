package domain

import "errors"

var (
	// ErrNotFound is returned when a requested record does not exist.
	ErrNotFound = errors.New("not found")
	// ErrDuplicateEmail is returned when attempting to register an already used email.
	ErrDuplicateEmail = errors.New("email already exists")
	// ErrTokenReused is returned when a previously rotated/revoked refresh token is presented.
	ErrTokenReused = errors.New("refresh token reused")
	// ErrTokenExpired is returned when a refresh token has passed its expiration timestamp.
	ErrTokenExpired = errors.New("refresh token expired")
	// ErrAuthMethodRequired is returned when a project is created or updated with no auth methods.
	ErrAuthMethodRequired = errors.New("at least one auth method is required")
	// ErrInvalidAuthMethod is returned when a project references an unsupported auth method.
	ErrInvalidAuthMethod = errors.New("unsupported auth method")
	// ErrOwnerNotFound is returned when the referenced project owner does not exist.
	ErrOwnerNotFound = errors.New("owner not found")
	// ErrTargetOwnerNotFound is returned when the target owner for a transfer does not exist.
	ErrTargetOwnerNotFound = errors.New("target owner not found")
	// ErrSelfTransfer is returned when attempting to transfer a project to its current owner.
	ErrSelfTransfer = errors.New("cannot transfer project to yourself")

	// ErrInvalidEmail is returned when an email address fails validation.
	ErrInvalidEmail = errors.New("invalid email address")
	// ErrWeakPassword is returned when a password does not meet minimum requirements.
	ErrWeakPassword = errors.New("password must be at least 8 characters")
	// ErrEmailAndPasswordRequired is returned when login is missing a valid email or password.
	ErrEmailAndPasswordRequired = errors.New("email and password are required")
	// ErrInvalidCredentials is returned when login credentials do not match a valid local account.
	ErrInvalidCredentials = errors.New("invalid email or password")
	// ErrRefreshTokenRequired is returned when refresh or logout is missing a refresh token.
	ErrRefreshTokenRequired = errors.New("refresh_token is required")
	// ErrProjectNameRequired is returned when a project name is empty or whitespace.
	ErrProjectNameRequired = errors.New("project name is required")
	// ErrProjectNameTooLong is returned when a project name exceeds MaxProjectNameLen characters.
	ErrProjectNameTooLong = errors.New("project name must be at most 120 characters")
	// ErrProjectUpdateRequired is returned when an update specifies neither name nor auth_methods.
	ErrProjectUpdateRequired = errors.New("at least one of name or auth_methods is required")
	// ErrGoogleOAuthDisabled is returned when Google OAuth endpoints are called without configuration.
	ErrGoogleOAuthDisabled = errors.New("google oauth is not configured")
	// ErrGoogleOAuthFailed is returned when exchanging a Google authorization code or fetching profile fails.
	ErrGoogleOAuthFailed = errors.New("failed to authenticate with google")
	// ErrGoogleInvalidEmail is returned when Google userinfo returns an invalid email address.
	ErrGoogleInvalidEmail = errors.New("google account returned invalid email")
	// ErrMissingAuthCode is returned when the OAuth callback is missing an authorization code.
	ErrMissingAuthCode = errors.New("missing authorization code")
	// ErrAPIKeyNameRequired is returned when an API key name is empty or whitespace.
	ErrAPIKeyNameRequired = errors.New("api key name is required")
	// ErrAPIKeyNameTooLong is returned when an API key name exceeds MaxAPIKeyNameLen characters.
	ErrAPIKeyNameTooLong = errors.New("api key name must be at most 120 characters")
	// ErrAPIKeyRevoked is returned when authenticating with a revoked API key.
	ErrAPIKeyRevoked = errors.New("api key revoked")
	// ErrInvalidAPIKey is returned when an API key is missing, malformed, or does not match any record.
	ErrInvalidAPIKey = errors.New("invalid api key")
	// ErrTokenRequired is returned when a verification or password reset token is missing.
	ErrTokenRequired = errors.New("token is required")
	// ErrInvalidOrExpiredToken is returned when a verification or password reset token is invalid, expired, or already used.
	ErrInvalidOrExpiredToken = errors.New("invalid or expired token")
	// ErrSessionIDMissing is returned when a session-scoped action requires a current session ID claim that is absent.
	ErrSessionIDMissing = errors.New("current session id is unavailable")
	// ErrUnknownAuditEventType is returned when recording an audit event with an unrecognized type.
	ErrUnknownAuditEventType = errors.New("unknown audit event type")
	// ErrMFANotConfigured is returned when MFA endpoints are used without MFA wiring.
	ErrMFANotConfigured = errors.New("mfa is not configured")
	// ErrMFAAlreadyEnabled is returned when starting enrollment while MFA is active.
	ErrMFAAlreadyEnabled = errors.New("mfa is already enabled")
	// ErrMFANotEnabled is returned when an MFA action needs active MFA.
	ErrMFANotEnabled = errors.New("mfa is not enabled")
	// ErrMFANoPendingEnrollment is returned when confirming without starting enrollment.
	ErrMFANoPendingEnrollment = errors.New("no pending mfa enrollment")
	// ErrInvalidMFACode is returned for a wrong, replayed, or expired TOTP/recovery code or challenge.
	ErrInvalidMFACode = errors.New("invalid mfa code")
	// ErrMFACodeRequired is returned when an MFA code is missing.
	ErrMFACodeRequired = errors.New("mfa code is required")
)
