package security

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // HMAC-SHA1 is required by RFC 4226/6238 TOTP.
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/Achiket123/auth-service/internal/application"
)

const (
	totpSecretBytes = 20 // 160-bit secret, RFC 4226 recommended minimum.
	totpPeriod      = 30 // seconds, RFC 6238 default time step.
	totpDigits      = 6
)

var _ application.TOTPService = (*TOTPService)(nil)

// TOTPService implements RFC 6238 time-based one-time passwords
// (HMAC-SHA1, 30-second period, 6 digits) and MFA recovery codes.
type TOTPService struct{}

// NewTOTPService constructs a TOTPService.
func NewTOTPService() *TOTPService { return &TOTPService{} }

// GenerateSecret creates a new base32-encoded 160-bit TOTP secret.
func (s *TOTPService) GenerateSecret() (string, error) {
	buf := make([]byte, totpSecretBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate totp secret: %w", err)
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(buf), nil
}

// CodeAt returns the TOTP code for secret at time t. It exists for tests and
// authenticator debugging; verification should use Verify.
func (s *TOTPService) CodeAt(secret string, t time.Time) (string, error) {
	key, err := decodeTOTPSecret(secret)
	if err != nil {
		return "", err
	}
	return hotpCode(key, t.Unix()/totpPeriod), nil
}

// Verify checks code against the current time step and one step either side
// (clock-skew tolerance). On success it returns the matched counter so the
// caller can persist it and reject replays of the same or older counters.
func (s *TOTPService) Verify(secret, code string, now time.Time) (int64, bool, error) {
	code = strings.TrimSpace(code)
	if len(code) != totpDigits {
		return 0, false, nil
	}
	for _, r := range code {
		if r < '0' || r > '9' {
			return 0, false, nil
		}
	}
	key, err := decodeTOTPSecret(secret)
	if err != nil {
		return 0, false, err
	}
	current := now.Unix() / totpPeriod
	matched := int64(0)
	ok := false
	for _, counter := range []int64{current - 1, current, current + 1} {
		if counter < 0 {
			continue
		}
		expected := hotpCode(key, counter)
		if subtle.ConstantTimeCompare([]byte(expected), []byte(code)) == 1 {
			matched = counter
			ok = true
		}
	}
	return matched, ok, nil
}

// GenerateRecoveryCodes creates count single-use recovery codes and their
// SHA-256 hashes. Only the hashes may be persisted.
func (s *TOTPService) GenerateRecoveryCodes(count int) ([]string, []string, error) {
	codes := make([]string, 0, count)
	hashes := make([]string, 0, count)
	for range count {
		buf := make([]byte, 10) // 80 bits of entropy per code.
		if _, err := rand.Read(buf); err != nil {
			return nil, nil, fmt.Errorf("generate recovery code: %w", err)
		}
		raw := strings.ToUpper(hex.EncodeToString(buf))
		code := raw[:5] + "-" + raw[5:10] + "-" + raw[10:15] + "-" + raw[15:]
		codes = append(codes, code)
		hashes = append(hashes, s.HashRecoveryCode(code))
	}
	return codes, hashes, nil
}

// HashRecoveryCode normalizes a recovery code (case and separators ignored)
// and returns its SHA-256 hex digest.
func (s *TOTPService) HashRecoveryCode(code string) string {
	normalized := strings.NewReplacer("-", "", " ", "").Replace(strings.ToUpper(strings.TrimSpace(code)))
	sum := sha256.Sum256([]byte(normalized))
	return hex.EncodeToString(sum[:])
}

func decodeTOTPSecret(secret string) ([]byte, error) {
	normalized := strings.ToUpper(strings.NewReplacer(" ", "", "-", "").Replace(strings.TrimSpace(secret)))
	if normalized == "" {
		return nil, fmt.Errorf("empty totp secret")
	}
	if rem := len(normalized) % 8; rem != 0 {
		normalized += strings.Repeat("=", 8-rem)
	}
	key, err := base32.StdEncoding.DecodeString(normalized)
	if err != nil {
		return nil, fmt.Errorf("decode totp secret: %w", err)
	}
	return key, nil
}

// hotpCode computes an RFC 4226 HOTP value with dynamic truncation.
func hotpCode(key []byte, counter int64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(counter))
	mac := hmac.New(sha1.New, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	value := (uint32(sum[offset])&0x7f)<<24 |
		uint32(sum[offset+1])<<16 |
		uint32(sum[offset+2])<<8 |
		uint32(sum[offset+3])
	mod := uint32(1)
	for range totpDigits {
		mod *= 10
	}
	return fmt.Sprintf("%06d", value%mod)
}
