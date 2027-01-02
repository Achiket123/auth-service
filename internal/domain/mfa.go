package domain

import "time"

const (
	// MFAChallengeTTL is how long a login MFA challenge stays valid.
	MFAChallengeTTL = 5 * time.Minute
	// MFAMaxChallengeAttempts is the maximum failed code attempts per challenge.
	MFAMaxChallengeAttempts = 5
	// MFARecoveryCodeCount is the number of recovery codes issued on enrollment.
	MFARecoveryCodeCount = 10
)

// MFAState is a user's TOTP enrollment state. Secret and PendingSecret are
// base32 TOTP secrets; they must never be audit-logged or returned after
// enrollment confirmation.
type MFAState struct {
	UserID            string
	PendingSecret     string
	Secret            string
	EnabledAt         *time.Time
	LastUsedCounter   int64
	RecoveryCodesLeft int
}

// Enabled reports whether TOTP MFA is active for the user.
func (s *MFAState) Enabled() bool {
	return s != nil && s.EnabledAt != nil && s.Secret != ""
}

// MFAChallenge is a single-use, short-lived login challenge issued after the
// first factor (password or Google OAuth) succeeds for an MFA-enabled user.
type MFAChallenge struct {
	UserID    string
	Provider  string
	Attempts  int
	ExpiresAt time.Time
	UsedAt    *time.Time
}
