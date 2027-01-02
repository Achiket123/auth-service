package httpapi

import (
	"slices"
	"time"

	"github.com/Achiket123/auth-service/internal/application"
	"github.com/Achiket123/auth-service/internal/domain"
)

type credentialsRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

type refreshTokenRequest struct {
	RefreshToken string `json:"refresh_token"`
}

type tokenRequest struct {
	Token string `json:"token"`
}

type emailRequest struct {
	Email string `json:"email"`
}

type resetPasswordRequest struct {
	Token    string `json:"token"`
	Password string `json:"password"`
}

type verifyEmailResponse struct {
	Message string        `json:"message"`
	User    *userResponse `json:"user"`
}

type userResponse struct {
	ID              string     `json:"id"`
	Email           string     `json:"email"`
	Provider        string     `json:"provider"`
	EmailVerifiedAt *time.Time `json:"email_verified_at"`
	CreatedAt       time.Time  `json:"created_at"`
}

type authResponse struct {
	AccessToken  string        `json:"access_token,omitempty"`
	RefreshToken string        `json:"refresh_token,omitempty"`
	TokenType    string        `json:"token_type,omitempty"`
	ExpiresIn    int64         `json:"expires_in,omitempty"`
	User         *userResponse `json:"user,omitempty"`
	// Set instead of tokens when login is held at the MFA challenge step.
	MFARequired       bool   `json:"mfa_required,omitempty"`
	MFAChallengeToken string `json:"mfa_challenge_token,omitempty"`
	MFAExpiresIn      int64  `json:"mfa_expires_in,omitempty"`
}

type mfaCodeRequest struct {
	Code string `json:"code"`
}

type mfaDisableRequest struct {
	Password string `json:"password"`
	Code     string `json:"code"`
}

type mfaLoginRequest struct {
	ChallengeToken string `json:"challenge_token"`
	Code           string `json:"code"`
}

type mfaStatusResponse struct {
	Enabled           bool `json:"enabled"`
	PendingEnrollment bool `json:"pending_enrollment"`
	RecoveryCodesLeft int  `json:"recovery_codes_left"`
}

type mfaEnrollmentResponse struct {
	Secret     string `json:"secret"`
	OTPAuthURL string `json:"otpauth_url"`
}

type mfaConfirmResponse struct {
	Enabled       bool     `json:"enabled"`
	RecoveryCodes []string `json:"recovery_codes"`
}

type authMethodInfo struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Available   bool   `json:"available"`
}

type authMethodsResponse struct {
	Methods []authMethodInfo `json:"methods"`
}

type projectResponse struct {
	ID          string    `json:"id"`
	OwnerID     string    `json:"owner_id"`
	Name        string    `json:"name"`
	AuthMethods []string  `json:"auth_methods"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type projectsListResponse struct {
	Projects []projectResponse `json:"projects"`
}

type createProjectRequest struct {
	Name        string   `json:"name"`
	AuthMethods []string `json:"auth_methods"`
}

type updateProjectRequest struct {
	Name        *string   `json:"name"`
	AuthMethods *[]string `json:"auth_methods"`
}

type transferProjectRequest struct {
	NewOwnerEmail string `json:"new_owner_email"`
}

type createAPIKeyRequest struct {
	Name string `json:"name"`
}

type apiKeyResponse struct {
	ID         string     `json:"id"`
	ProjectID  string     `json:"project_id"`
	Name       string     `json:"name"`
	Prefix     string     `json:"prefix"`
	Last4      string     `json:"last4"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at"`
	RevokedAt  *time.Time `json:"revoked_at"`
}

type createAPIKeyResponse struct {
	apiKeyResponse
	Key string `json:"key"`
}

type apiKeysListResponse struct {
	APIKeys []apiKeyResponse `json:"api_keys"`
}

type sessionResponse struct {
	ID         string     `json:"id"`
	Device     *string    `json:"device"`
	UserAgent  *string    `json:"user_agent"`
	IPAddress  *string    `json:"ip_address"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at"`
	ExpiresAt  time.Time  `json:"expires_at"`
	IsCurrent  bool       `json:"is_current"`
}

type sessionsListResponse struct {
	Sessions []sessionResponse `json:"sessions"`
}

type revokeOtherSessionsResponse struct {
	Message      string `json:"message"`
	RevokedCount int64  `json:"revoked_count"`
}

func toUserResponse(u *domain.User) *userResponse {
	if u == nil {
		return nil
	}
	return &userResponse{
		ID:              u.ID,
		Email:           u.Email,
		Provider:        u.Provider,
		EmailVerifiedAt: u.EmailVerifiedAt,
		CreatedAt:       u.CreatedAt,
	}
}

func toAuthResponse(res *application.AuthResult) authResponse {
	return authResponse{
		AccessToken:       res.AccessToken,
		RefreshToken:      res.RefreshToken,
		TokenType:         res.TokenType,
		ExpiresIn:         res.ExpiresIn,
		User:              toUserResponse(res.User),
		MFARequired:       res.MFARequired,
		MFAChallengeToken: res.MFAChallengeToken,
		MFAExpiresIn:      res.MFAExpiresIn,
	}
}

func toAuthMethodsResponse(methods []domain.AuthMethodInfo) authMethodsResponse {
	out := make([]authMethodInfo, len(methods))
	for i, m := range methods {
		out[i] = authMethodInfo{
			ID:          m.ID,
			Name:        m.Name,
			Description: m.Description,
			Available:   m.Available,
		}
	}
	return authMethodsResponse{Methods: out}
}

func toProjectResponse(p *domain.Project) projectResponse {
	methods := slices.Clone(p.AuthMethods)
	if methods == nil {
		methods = []string{}
	}
	return projectResponse{
		ID:          p.ID,
		OwnerID:     p.OwnerID,
		Name:        p.Name,
		AuthMethods: methods,
		CreatedAt:   p.CreatedAt,
		UpdatedAt:   p.UpdatedAt,
	}
}

func toProjectsListResponse(projects []*domain.Project) projectsListResponse {
	out := make([]projectResponse, len(projects))
	for i, p := range projects {
		out[i] = toProjectResponse(p)
	}
	return projectsListResponse{Projects: out}
}

func toAPIKeyResponse(k *domain.APIKey) apiKeyResponse {
	return apiKeyResponse{
		ID:         k.ID,
		ProjectID:  k.ProjectID,
		Name:       k.Name,
		Prefix:     k.KeyPrefix,
		Last4:      k.KeyLast4,
		CreatedAt:  k.CreatedAt,
		LastUsedAt: k.LastUsedAt,
		RevokedAt:  k.RevokedAt,
	}
}

func toCreateAPIKeyResponse(created *application.CreatedAPIKey) createAPIKeyResponse {
	return createAPIKeyResponse{
		apiKeyResponse: toAPIKeyResponse(created.Key),
		Key:            created.Plaintext,
	}
}

func toAPIKeysListResponse(keys []*domain.APIKey) apiKeysListResponse {
	out := make([]apiKeyResponse, len(keys))
	for i, k := range keys {
		out[i] = toAPIKeyResponse(k)
	}
	return apiKeysListResponse{APIKeys: out}
}

func nullableStringPtr(s string) *string {
	if s == "" {
		return nil
	}
	cp := s
	return &cp
}

func toSessionsListResponse(sessions []application.SessionInfo) sessionsListResponse {
	out := make([]sessionResponse, len(sessions))
	for i, item := range sessions {
		sess := item.Session
		out[i] = sessionResponse{
			ID:         sess.ID,
			Device:     nullableStringPtr(sess.Device),
			UserAgent:  nullableStringPtr(sess.UserAgent),
			IPAddress:  nullableStringPtr(sess.IPAddress),
			CreatedAt:  sess.CreatedAt,
			LastUsedAt: sess.LastUsedAt,
			ExpiresAt:  sess.ExpiresAt,
			IsCurrent:  item.IsCurrent,
		}
	}
	return sessionsListResponse{Sessions: out}
}

type auditEventResponse struct {
	ID           string            `json:"id"`
	EventType    string            `json:"event_type"`
	Email        *string           `json:"email"`
	ResourceType *string           `json:"resource_type"`
	ResourceID   *string           `json:"resource_id"`
	IPAddress    *string           `json:"ip_address"`
	UserAgent    *string           `json:"user_agent"`
	Metadata     map[string]string `json:"metadata"`
	CreatedAt    time.Time         `json:"created_at"`
}

type auditLogResponse struct {
	Events []auditEventResponse `json:"events"`
}

func toAuditLogResponse(events []*domain.AuditEvent) auditLogResponse {
	out := make([]auditEventResponse, len(events))
	for i, event := range events {
		metadata := event.Metadata
		if metadata == nil {
			metadata = map[string]string{}
		}
		out[i] = auditEventResponse{
			ID:           event.ID,
			EventType:    event.EventType,
			Email:        nullableStringPtr(event.Email),
			ResourceType: nullableStringPtr(event.ResourceType),
			ResourceID:   nullableStringPtr(event.ResourceID),
			IPAddress:    nullableStringPtr(event.IPAddress),
			UserAgent:    nullableStringPtr(event.UserAgent),
			Metadata:     metadata,
			CreatedAt:    event.CreatedAt,
		}
	}
	return auditLogResponse{Events: out}
}
