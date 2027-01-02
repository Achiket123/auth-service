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

// MFAEnrollment is returned once when enrollment starts. The secret is shown
// only here (and in the otpauth URL) so the user can add it to an
// authenticator app; it is never returned again.
type MFAEnrollment struct {
	Secret     string
	OTPAuthURL string
}

// MFAStatus summarizes a user's MFA state without exposing secrets.
type MFAStatus struct {
	Enabled           bool
	PendingEnrollment bool
	RecoveryCodesLeft int
}

func (s *AuthService) mfaConfigured() bool {
	return s.mfa != nil && s.totp != nil
}

// MFAStatus returns the caller's MFA state.
func (s *AuthService) MFAStatus(ctx context.Context, userID string) (*MFAStatus, error) {
	if !s.mfaConfigured() {
		return nil, domain.ErrMFANotConfigured
	}
	state, err := s.mfa.GetMFAState(ctx, userID)
	if errors.Is(err, domain.ErrNotFound) {
		return &MFAStatus{}, nil
	}
	if err != nil {
		return nil, err
	}
	return &MFAStatus{
		Enabled:           state.Enabled(),
		PendingEnrollment: !state.Enabled() && state.PendingSecret != "",
		RecoveryCodesLeft: state.RecoveryCodesLeft,
	}, nil
}

// StartTOTPEnrollment generates a pending TOTP secret for the caller.
// Starting again replaces the previous pending secret. MFA is not active
// until ConfirmTOTPEnrollment succeeds with a code from the secret.
func (s *AuthService) StartTOTPEnrollment(ctx context.Context, userID string) (*MFAEnrollment, error) {
	if !s.mfaConfigured() {
		return nil, domain.ErrMFANotConfigured
	}
	user, err := s.users.GetUserByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	secret, err := s.totp.GenerateSecret()
	if err != nil {
		return nil, fmt.Errorf("generate totp secret: %w", err)
	}
	if err := s.mfa.SetPendingTOTPSecret(ctx, userID, secret); err != nil {
		return nil, err
	}
	label := url.PathEscape("auth-service:" + user.Email)
	otpauth := "otpauth://totp/" + label + "?secret=" + secret +
		"&issuer=auth-service&algorithm=SHA1&digits=6&period=30"
	return &MFAEnrollment{Secret: secret, OTPAuthURL: otpauth}, nil
}

// ConfirmTOTPEnrollment verifies a code against the pending secret, enables
// MFA, and returns single-use recovery codes (shown only this once; only
// their hashes are stored).
func (s *AuthService) ConfirmTOTPEnrollment(ctx context.Context, userID, code string, meta domain.SessionMetadata) ([]string, error) {
	if !s.mfaConfigured() {
		return nil, domain.ErrMFANotConfigured
	}
	code = strings.TrimSpace(code)
	if code == "" {
		return nil, domain.ErrMFACodeRequired
	}
	state, err := s.mfa.GetMFAState(ctx, userID)
	if errors.Is(err, domain.ErrNotFound) || (err == nil && state.PendingSecret == "" && !state.Enabled()) {
		return nil, domain.ErrMFANoPendingEnrollment
	}
	if err != nil {
		return nil, err
	}
	if state.Enabled() {
		return nil, domain.ErrMFAAlreadyEnabled
	}
	counter, ok, err := s.totp.Verify(state.PendingSecret, code, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, domain.ErrInvalidMFACode
	}
	codes, hashes, err := s.totp.GenerateRecoveryCodes(domain.MFARecoveryCodeCount)
	if err != nil {
		return nil, fmt.Errorf("generate recovery codes: %w", err)
	}
	if err := s.mfa.EnableTOTP(ctx, userID, state.PendingSecret, counter, hashes); err != nil {
		return nil, err
	}
	if user, err := s.users.GetUserByID(ctx, userID); err == nil {
		s.audit.recordForUser(ctx, user, domain.AuditEventMFAEnabled, meta,
			map[string]string{"method": "totp"})
	}
	return codes, nil
}

// DisableMFA turns MFA off. Local accounts must prove both their password
// and a TOTP or recovery code; OAuth-only accounts (no password) prove a
// TOTP or recovery code. The presented code is consumed either way.
func (s *AuthService) DisableMFA(ctx context.Context, userID, password, code string, meta domain.SessionMetadata) error {
	if !s.mfaConfigured() {
		return domain.ErrMFANotConfigured
	}
	code = strings.TrimSpace(code)
	if code == "" {
		return domain.ErrMFACodeRequired
	}
	user, err := s.users.GetUserByID(ctx, userID)
	if err != nil {
		return err
	}
	state, err := s.mfa.GetMFAState(ctx, userID)
	if errors.Is(err, domain.ErrNotFound) || (err == nil && !state.Enabled()) {
		return domain.ErrMFANotEnabled
	}
	if err != nil {
		return err
	}
	if user.PasswordHash != nil {
		if password == "" {
			return domain.ErrInvalidCredentials
		}
		ok, err := s.hasher.Verify(password, *user.PasswordHash)
		if err != nil {
			return fmt.Errorf("verify password: %w", err)
		}
		if !ok {
			return domain.ErrInvalidCredentials
		}
	}
	if err := s.verifyAndConsumeMFACode(ctx, state, code); err != nil {
		return err
	}
	if err := s.mfa.DisableMFA(ctx, userID); err != nil {
		return err
	}
	s.audit.recordForUser(ctx, user, domain.AuditEventMFADisabled, meta,
		map[string]string{"method": "totp"})
	return nil
}

// completeFirstFactorLogin issues a session, unless the user has MFA
// enabled, in which case it issues a short-lived challenge instead and no
// session tokens. Non-MFA users see no change in behaviour.
func (s *AuthService) completeFirstFactorLogin(ctx context.Context, user *domain.User, provider, method string, meta domain.SessionMetadata) (*AuthResult, error) {
	if s.mfaConfigured() {
		state, err := s.mfa.GetMFAState(ctx, user.ID)
		if err != nil && !errors.Is(err, domain.ErrNotFound) {
			return nil, err
		}
		if err == nil && state.Enabled() {
			raw, hash, err := s.tokenGen.Generate()
			if err != nil {
				return nil, fmt.Errorf("generate mfa challenge: %w", err)
			}
			expiresAt := time.Now().UTC().Add(s.mfaChallengeTTL)
			if err := s.mfa.CreateMFAChallenge(ctx, user.ID, hash, provider, expiresAt); err != nil {
				return nil, fmt.Errorf("store mfa challenge: %w", err)
			}
			return &AuthResult{
				MFARequired:       true,
				MFAChallengeToken: raw,
				MFAExpiresIn:      int64(s.mfaChallengeTTL.Seconds()),
			}, nil
		}
	}
	result, err := s.issueSession(ctx, user, meta)
	if err != nil {
		return nil, err
	}
	s.audit.recordForUser(ctx, user, domain.AuditEventLoginSucceeded, meta,
		map[string]string{"provider": provider, "method": method})
	return result, nil
}

// CompleteMFALogin verifies a TOTP or recovery code against a login
// challenge and, on success, issues the session that the first factor held
// back. Challenges are single-use, expire quickly, and lock after
// domain.MFAMaxChallengeAttempts failed codes.
func (s *AuthService) CompleteMFALogin(ctx context.Context, challengeToken, code string, meta domain.SessionMetadata) (*AuthResult, error) {
	if !s.mfaConfigured() {
		return nil, domain.ErrMFANotConfigured
	}
	challengeToken = strings.TrimSpace(challengeToken)
	code = strings.TrimSpace(code)
	if challengeToken == "" || code == "" {
		return nil, domain.ErrMFACodeRequired
	}
	tokenHash := s.tokenGen.Hash(challengeToken)
	challenge, err := s.mfa.GetMFAChallenge(ctx, tokenHash)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return nil, domain.ErrInvalidMFACode
		}
		return nil, err
	}
	now := time.Now().UTC()
	if challenge.UsedAt != nil || !challenge.ExpiresAt.After(now) ||
		challenge.Attempts >= domain.MFAMaxChallengeAttempts {
		return nil, domain.ErrInvalidMFACode
	}
	user, err := s.users.GetUserByID(ctx, challenge.UserID)
	if err != nil {
		return nil, err
	}
	state, err := s.mfa.GetMFAState(ctx, challenge.UserID)
	if err != nil || !state.Enabled() {
		return nil, domain.ErrInvalidMFACode
	}

	// Verify without consuming first, so a concurrent duplicate request
	// cannot burn the code: the challenge consume below picks one winner.
	counter, isTOTP, verifyErr := s.totp.Verify(state.Secret, code, now)
	if verifyErr != nil {
		return nil, verifyErr
	}
	if isTOTP && counter <= state.LastUsedCounter {
		s.recordMFAChallengeFailure(ctx, tokenHash, user, challenge.Provider, meta, "code_replayed")
		return nil, domain.ErrInvalidMFACode
	}
	isRecovery := false
	if !isTOTP {
		exists, err := s.mfa.RecoveryCodeExists(ctx, user.ID, s.totp.HashRecoveryCode(code))
		if err != nil {
			return nil, err
		}
		isRecovery = exists
	}
	if !isTOTP && !isRecovery {
		s.recordMFAChallengeFailure(ctx, tokenHash, user, challenge.Provider, meta, "invalid_code")
		return nil, domain.ErrInvalidMFACode
	}

	if _, err := s.mfa.ConsumeMFAChallenge(ctx, tokenHash, now); err != nil {
		return nil, domain.ErrInvalidMFACode
	}

	if isTOTP {
		claimed, err := s.mfa.ClaimTOTPCounter(ctx, user.ID, counter)
		if err != nil {
			return nil, err
		}
		if !claimed {
			s.audit.recordForUser(ctx, user, domain.AuditEventMFAChallengeFailed, meta,
				map[string]string{"provider": challenge.Provider, "method": "totp", "reason": "code_replayed"})
			return nil, domain.ErrInvalidMFACode
		}
	} else {
		consumed, err := s.mfa.ConsumeRecoveryCode(ctx, user.ID, s.totp.HashRecoveryCode(code))
		if err != nil {
			return nil, err
		}
		if !consumed {
			s.audit.recordForUser(ctx, user, domain.AuditEventMFAChallengeFailed, meta,
				map[string]string{"provider": challenge.Provider, "method": "recovery_code", "reason": "invalid_code"})
			return nil, domain.ErrInvalidMFACode
		}
	}

	method := "totp"
	if isRecovery {
		method = "recovery_code"
	}
	result, err := s.issueSession(ctx, user, meta)
	if err != nil {
		return nil, err
	}
	s.audit.recordForUser(ctx, user, domain.AuditEventMFAChallengeSucceeded, meta,
		map[string]string{"provider": challenge.Provider, "method": method})
	s.audit.recordForUser(ctx, user, domain.AuditEventLoginSucceeded, meta,
		map[string]string{"provider": challenge.Provider, "method": method})
	return result, nil
}

func (s *AuthService) recordMFAChallengeFailure(ctx context.Context, tokenHash string, user *domain.User, provider string, meta domain.SessionMetadata, reason string) {
	_ = s.mfa.RecordMFAChallengeFailure(ctx, tokenHash)
	s.audit.recordForUser(ctx, user, domain.AuditEventMFAChallengeFailed, meta,
		map[string]string{"provider": provider, "method": "totp", "reason": reason})
}

// verifyAndConsumeMFACode checks a TOTP code (claiming its counter against
// replay) or, failing that, a single-use recovery code.
func (s *AuthService) verifyAndConsumeMFACode(ctx context.Context, state *domain.MFAState, code string) error {
	counter, ok, err := s.totp.Verify(state.Secret, code, time.Now().UTC())
	if err != nil {
		return err
	}
	if ok {
		claimed, err := s.mfa.ClaimTOTPCounter(ctx, state.UserID, counter)
		if err != nil {
			return err
		}
		if !claimed {
			return domain.ErrInvalidMFACode
		}
		return nil
	}
	consumed, err := s.mfa.ConsumeRecoveryCode(ctx, state.UserID, s.totp.HashRecoveryCode(code))
	if err != nil {
		return err
	}
	if !consumed {
		return domain.ErrInvalidMFACode
	}
	return nil
}
