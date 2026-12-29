package security

import (
	"errors"
	"fmt"
	"time"

	"github.com/Achiket123/auth-service/internal/application"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

var _ application.AccessTokenService = (*JWTService)(nil)

// AccessClaims defines the JWT payload for access tokens.
type AccessClaims struct {
	Email     string `json:"email"`
	SessionID string `json:"sid,omitempty"`
	jwt.RegisteredClaims
}

// JWTService implements application.AccessTokenService using HS256 JWTs.
type JWTService struct {
	secret string
}

// NewJWTService constructs a JWTService configured with the given HS256 signing secret.
func NewJWTService(secret string) *JWTService {
	return &JWTService{secret: secret}
}

// Issue signs a short-lived HS256 JWT for the given user and session family ID.
func (s *JWTService) Issue(userID, email, sessionID string, ttl time.Duration) (string, error) {
	return IssueSessionAccessToken(userID, email, sessionID, s.secret, ttl)
}

// Verify validates an HS256 JWT and returns its application claims.
func (s *JWTService) Verify(tokenStr string) (*application.AccessClaims, error) {
	claims, err := VerifyAccessToken(tokenStr, s.secret)
	if err != nil {
		return nil, err
	}
	out := &application.AccessClaims{
		Subject:   claims.Subject,
		Email:     claims.Email,
		SessionID: claims.SessionID,
		ID:        claims.ID,
	}
	if claims.IssuedAt != nil {
		out.IssuedAt = claims.IssuedAt.Time
	}
	if claims.ExpiresAt != nil {
		out.ExpiresAt = claims.ExpiresAt.Time
	}
	return out, nil
}

// IssueAccessToken signs a short-lived HS256 JWT for the given user without a session ID claim.
func IssueAccessToken(userID, email, secret string, ttl time.Duration) (string, error) {
	return issueAccessTokenAt(userID, email, "", secret, ttl, time.Now())
}

// IssueSessionAccessToken signs a short-lived HS256 JWT for the given user and session ID.
func IssueSessionAccessToken(userID, email, sessionID, secret string, ttl time.Duration) (string, error) {
	return issueAccessTokenAt(userID, email, sessionID, secret, ttl, time.Now())
}

func issueAccessTokenAt(userID, email, sessionID, secret string, ttl time.Duration, now time.Time) (string, error) {
	if secret == "" {
		return "", errors.New("jwt secret is empty")
	}

	claims := AccessClaims{
		Email:     email,
		SessionID: sessionID,
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   userID,
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(ttl)),
			ID:        uuid.NewString(),
		},
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := token.SignedString([]byte(secret))
	if err != nil {
		return "", fmt.Errorf("sign access token: %w", err)
	}
	return signed, nil
}

// VerifyAccessToken validates an HS256 JWT and returns its claims.
func VerifyAccessToken(tokenStr, secret string) (*AccessClaims, error) {
	if tokenStr == "" || secret == "" {
		return nil, errors.New("invalid token or secret")
	}

	claims := &AccessClaims{}
	token, err := jwt.ParseWithClaims(
		tokenStr,
		claims,
		func(t *jwt.Token) (any, error) {
			if t.Method.Alg() != jwt.SigningMethodHS256.Alg() {
				return nil, fmt.Errorf("unexpected signing method: %s", t.Header["alg"])
			}
			return []byte(secret), nil
		},
		jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}),
		jwt.WithExpirationRequired(),
	)
	if err != nil {
		return nil, err
	}
	if !token.Valid || claims.Subject == "" {
		return nil, errors.New("invalid access token claims")
	}
	return claims, nil
}
