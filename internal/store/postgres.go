package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// PostgresStore implements Store backed by PostgreSQL via pgxpool.
type PostgresStore struct {
	pool *pgxpool.Pool
}

// NewPostgresStore connects to PostgreSQL and verifies connectivity.
func NewPostgresStore(ctx context.Context, databaseURL string) (*PostgresStore, error) {
	pool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		return nil, fmt.Errorf("create pgx pool: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping postgres: %w", err)
	}
	return &PostgresStore{pool: pool}, nil
}

// Close closes the underlying connection pool.
func (s *PostgresStore) Close() {
	s.pool.Close()
}

// Ping verifies database connectivity.
func (s *PostgresStore) Ping(ctx context.Context) error {
	return s.pool.Ping(ctx)
}

// CreateUser inserts a new password-based local user.
func (s *PostgresStore) CreateUser(ctx context.Context, email, passwordHash string) (*User, error) {
	const query = `
		INSERT INTO users (email, password_hash, provider)
		VALUES ($1, $2, 'local')
		RETURNING id::text, email, password_hash, provider, provider_id, created_at`

	var u User
	err := s.pool.QueryRow(ctx, query, email, passwordHash).Scan(
		&u.ID, &u.Email, &u.PasswordHash, &u.Provider, &u.ProviderID, &u.CreatedAt,
	)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return nil, ErrDuplicateEmail
		}
		return nil, fmt.Errorf("insert user: %w", err)
	}
	return &u, nil
}

// FindOrCreateOAuthUser finds an existing user by email or inserts a new OAuth-only user.
func (s *PostgresStore) FindOrCreateOAuthUser(ctx context.Context, email, provider, providerID string) (*User, error) {
	const query = `
		INSERT INTO users (email, password_hash, provider, provider_id)
		VALUES ($1, NULL, $2, $3)
		ON CONFLICT (email) DO UPDATE
		SET provider = COALESCE(NULLIF(users.provider, ''), EXCLUDED.provider),
		    provider_id = COALESCE(users.provider_id, EXCLUDED.provider_id)
		RETURNING id::text, email, password_hash, provider, provider_id, created_at`

	var u User
	err := s.pool.QueryRow(ctx, query, email, provider, providerID).Scan(
		&u.ID, &u.Email, &u.PasswordHash, &u.Provider, &u.ProviderID, &u.CreatedAt,
	)
	if err != nil {
		return nil, fmt.Errorf("upsert oauth user: %w", err)
	}
	return &u, nil
}

// GetUserByEmail fetches a user by normalized email address.
func (s *PostgresStore) GetUserByEmail(ctx context.Context, email string) (*User, error) {
	const query = `
		SELECT id::text, email, password_hash, provider, provider_id, created_at
		FROM users
		WHERE email = $1`

	return s.scanUser(ctx, query, email)
}

// GetUserByID fetches a user by UUID.
func (s *PostgresStore) GetUserByID(ctx context.Context, id string) (*User, error) {
	const query = `
		SELECT id::text, email, password_hash, provider, provider_id, created_at
		FROM users
		WHERE id = $1::uuid`

	return s.scanUser(ctx, query, id)
}

func (s *PostgresStore) scanUser(ctx context.Context, query string, arg any) (*User, error) {
	var u User
	err := s.pool.QueryRow(ctx, query, arg).Scan(
		&u.ID, &u.Email, &u.PasswordHash, &u.Provider, &u.ProviderID, &u.CreatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("query user: %w", err)
	}
	return &u, nil
}

// CreateRefreshToken persists a new hashed refresh token in a token family.
func (s *PostgresStore) CreateRefreshToken(ctx context.Context, userID, tokenHash, familyID string, expiresAt time.Time) error {
	const query = `
		INSERT INTO refresh_tokens (user_id, token_hash, family_id, expires_at)
		VALUES ($1::uuid, $2, $3::uuid, $4)`

	if _, err := s.pool.Exec(ctx, query, userID, tokenHash, familyID, expiresAt); err != nil {
		return fmt.Errorf("insert refresh token: %w", err)
	}
	return nil
}

// RotateRefreshToken validates oldTokenHash, detects reuse of revoked tokens (revoking the entire
// token family if detected), marks the old token revoked, and inserts newTokenHash in the same family.
// Returns the owning User and the familyID on success.
func (s *PostgresStore) RotateRefreshToken(ctx context.Context, oldTokenHash, newTokenHash string, newExpiresAt time.Time) (*User, string, error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return nil, "", fmt.Errorf("begin tx: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck

	const selectToken = `
		SELECT id::text, user_id::text, family_id::text, expires_at, revoked_at
		FROM refresh_tokens
		WHERE token_hash = $1
		FOR UPDATE`

	var tokenID, userID, familyID string
	var expiresAt time.Time
	var revokedAt *time.Time

	err = tx.QueryRow(ctx, selectToken, oldTokenHash).Scan(&tokenID, &userID, &familyID, &expiresAt, &revokedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, "", ErrNotFound
		}
		return nil, "", fmt.Errorf("select refresh token: %w", err)
	}

	// Reuse detection: if an already-revoked token is presented again, invalidate the whole family.
	if revokedAt != nil {
		if _, err := tx.Exec(ctx,
			`UPDATE refresh_tokens SET revoked_at = NOW() WHERE family_id = $1::uuid AND revoked_at IS NULL`,
			familyID,
		); err != nil {
			return nil, "", fmt.Errorf("revoke token family: %w", err)
		}
		if err := tx.Commit(ctx); err != nil {
			return nil, "", fmt.Errorf("commit family revocation: %w", err)
		}
		return nil, "", ErrTokenReused
	}

	if !expiresAt.After(time.Now()) {
		return nil, "", ErrTokenExpired
	}

	tag, err := tx.Exec(ctx,
		`UPDATE refresh_tokens SET revoked_at = NOW() WHERE id = $1::uuid AND revoked_at IS NULL`,
		tokenID,
	)
	if err != nil {
		return nil, "", fmt.Errorf("revoke old refresh token: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return nil, "", ErrTokenReused
	}

	if _, err := tx.Exec(ctx,
		`INSERT INTO refresh_tokens (user_id, token_hash, family_id, expires_at) VALUES ($1::uuid, $2, $3::uuid, $4)`,
		userID, newTokenHash, familyID, newExpiresAt,
	); err != nil {
		return nil, "", fmt.Errorf("insert rotated refresh token: %w", err)
	}

	var u User
	err = tx.QueryRow(ctx,
		`SELECT id::text, email, password_hash, provider, provider_id, created_at FROM users WHERE id = $1::uuid`,
		userID,
	).Scan(&u.ID, &u.Email, &u.PasswordHash, &u.Provider, &u.ProviderID, &u.CreatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, "", ErrNotFound
		}
		return nil, "", fmt.Errorf("load token owner: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, "", fmt.Errorf("commit rotation: %w", err)
	}

	return &u, familyID, nil
}

// RevokeRefreshToken marks a single refresh token as revoked by its hash.
func (s *PostgresStore) RevokeRefreshToken(ctx context.Context, tokenHash string) error {
	const query = `
		UPDATE refresh_tokens
		SET revoked_at = NOW()
		WHERE token_hash = $1 AND revoked_at IS NULL`

	if _, err := s.pool.Exec(ctx, query, tokenHash); err != nil {
		return fmt.Errorf("revoke refresh token: %w", err)
	}
	return nil
}

// CreateProject inserts a new project and its selected auth methods in a single transaction.
func (s *PostgresStore) CreateProject(ctx context.Context, ownerID, name string, authMethods []string) (*Project, error) {
	if len(authMethods) == 0 {
		return nil, ErrAuthMethodRequired
	}

	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return nil, fmt.Errorf("begin tx: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck

	const insertProject = `
		INSERT INTO projects (owner_id, name)
		VALUES ($1::uuid, $2)
		RETURNING id::text, owner_id::text, name, created_at, updated_at`

	var p Project
	err = tx.QueryRow(ctx, insertProject, ownerID, name).Scan(
		&p.ID, &p.OwnerID, &p.Name, &p.CreatedAt, &p.UpdatedAt,
	)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23503" {
			return nil, ErrOwnerNotFound
		}
		return nil, fmt.Errorf("insert project: %w", err)
	}

	if err := insertProjectAuthMethods(ctx, tx, p.ID, authMethods); err != nil {
		return nil, err
	}

	methods, err := loadProjectAuthMethods(ctx, tx, p.ID)
	if err != nil {
		return nil, err
	}
	p.AuthMethods = methods

	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("commit project creation: %w", err)
	}
	return &p, nil
}

// ListProjectsByOwner returns all projects owned by ownerID along with their selected auth methods.
func (s *PostgresStore) ListProjectsByOwner(ctx context.Context, ownerID string) ([]*Project, error) {
	const query = `
		SELECT p.id::text,
		       p.owner_id::text,
		       p.name,
		       COALESCE(
		           (SELECT ARRAY_AGG(pam.method ORDER BY pam.method)
		            FROM project_auth_methods pam
		            WHERE pam.project_id = p.id),
		           '{}'::text[]
		       ),
		       p.created_at,
		       p.updated_at
		FROM projects p
		WHERE p.owner_id = $1::uuid
		ORDER BY p.created_at DESC, p.id ASC`

	rows, err := s.pool.Query(ctx, query, ownerID)
	if err != nil {
		return nil, fmt.Errorf("list projects: %w", err)
	}
	defer rows.Close()

	projects := make([]*Project, 0)
	for rows.Next() {
		var p Project
		if err := rows.Scan(&p.ID, &p.OwnerID, &p.Name, &p.AuthMethods, &p.CreatedAt, &p.UpdatedAt); err != nil {
			return nil, fmt.Errorf("scan project: %w", err)
		}
		if p.AuthMethods == nil {
			p.AuthMethods = []string{}
		}
		projects = append(projects, &p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate projects: %w", err)
	}
	return projects, nil
}

// GetProjectByOwner fetches a single project only if it belongs to ownerID.
func (s *PostgresStore) GetProjectByOwner(ctx context.Context, projectID, ownerID string) (*Project, error) {
	const query = `
		SELECT p.id::text,
		       p.owner_id::text,
		       p.name,
		       COALESCE(
		           (SELECT ARRAY_AGG(pam.method ORDER BY pam.method)
		            FROM project_auth_methods pam
		            WHERE pam.project_id = p.id),
		           '{}'::text[]
		       ),
		       p.created_at,
		       p.updated_at
		FROM projects p
		WHERE p.id = $1::uuid AND p.owner_id = $2::uuid`

	var p Project
	err := s.pool.QueryRow(ctx, query, projectID, ownerID).Scan(
		&p.ID, &p.OwnerID, &p.Name, &p.AuthMethods, &p.CreatedAt, &p.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("get project: %w", err)
	}
	if p.AuthMethods == nil {
		p.AuthMethods = []string{}
	}
	return &p, nil
}

// UpdateProject updates a project's name and/or selected auth methods atomically.
// Only the current owner may update the project; non-owners receive ErrNotFound.
func (s *PostgresStore) UpdateProject(ctx context.Context, projectID, ownerID string, name *string, authMethods []string) (*Project, error) {
	if authMethods != nil && len(authMethods) == 0 {
		return nil, ErrAuthMethodRequired
	}

	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return nil, fmt.Errorf("begin tx: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck

	var currentName string
	err = tx.QueryRow(ctx,
		`SELECT name FROM projects WHERE id = $1::uuid AND owner_id = $2::uuid FOR UPDATE`,
		projectID, ownerID,
	).Scan(&currentName)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("lock project for update: %w", err)
	}

	newName := currentName
	if name != nil {
		newName = *name
	}

	if authMethods != nil {
		if _, err := tx.Exec(ctx,
			`DELETE FROM project_auth_methods WHERE project_id = $1::uuid`,
			projectID,
		); err != nil {
			return nil, fmt.Errorf("clear project auth methods: %w", err)
		}
		if err := insertProjectAuthMethods(ctx, tx, projectID, authMethods); err != nil {
			return nil, err
		}
	}

	var p Project
	err = tx.QueryRow(ctx,
		`UPDATE projects
		 SET name = $1, updated_at = NOW()
		 WHERE id = $2::uuid AND owner_id = $3::uuid
		 RETURNING id::text, owner_id::text, name, created_at, updated_at`,
		newName, projectID, ownerID,
	).Scan(&p.ID, &p.OwnerID, &p.Name, &p.CreatedAt, &p.UpdatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("update project: %w", err)
	}

	methods, err := loadProjectAuthMethods(ctx, tx, p.ID)
	if err != nil {
		return nil, err
	}
	p.AuthMethods = methods

	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("commit project update: %w", err)
	}
	return &p, nil
}

// DeleteProject deletes a project owned by ownerID. Dependent rows in project_auth_methods
// are removed via ON DELETE CASCADE. Returns ErrNotFound if missing or not owned.
func (s *PostgresStore) DeleteProject(ctx context.Context, projectID, ownerID string) error {
	tag, err := s.pool.Exec(ctx,
		`DELETE FROM projects WHERE id = $1::uuid AND owner_id = $2::uuid`,
		projectID, ownerID,
	)
	if err != nil {
		return fmt.Errorf("delete project: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// TransferProject atomically transfers ownership of projectID from currentOwnerID to the user
// identified by newOwnerEmail. Ownership is checked first so non-owners receive ErrNotFound.
func (s *PostgresStore) TransferProject(ctx context.Context, projectID, currentOwnerID, newOwnerEmail string) (*Project, error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return nil, fmt.Errorf("begin tx: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck

	var lockedID string
	err = tx.QueryRow(ctx,
		`SELECT id::text FROM projects WHERE id = $1::uuid AND owner_id = $2::uuid FOR UPDATE`,
		projectID, currentOwnerID,
	).Scan(&lockedID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("lock project for transfer: %w", err)
	}

	var newOwnerID string
	err = tx.QueryRow(ctx,
		`SELECT id::text FROM users WHERE email = $1 FOR KEY SHARE`,
		newOwnerEmail,
	).Scan(&newOwnerID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrTargetOwnerNotFound
		}
		return nil, fmt.Errorf("lookup target owner: %w", err)
	}

	if newOwnerID == currentOwnerID {
		return nil, ErrSelfTransfer
	}

	var p Project
	err = tx.QueryRow(ctx,
		`UPDATE projects
		 SET owner_id = $1::uuid, updated_at = NOW()
		 WHERE id = $2::uuid AND owner_id = $3::uuid
		 RETURNING id::text, owner_id::text, name, created_at, updated_at`,
		newOwnerID, projectID, currentOwnerID,
	).Scan(&p.ID, &p.OwnerID, &p.Name, &p.CreatedAt, &p.UpdatedAt)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23503" {
			return nil, ErrTargetOwnerNotFound
		}
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("transfer project: %w", err)
	}

	methods, err := loadProjectAuthMethods(ctx, tx, p.ID)
	if err != nil {
		return nil, err
	}
	p.AuthMethods = methods

	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("commit project transfer: %w", err)
	}
	return &p, nil
}

func insertProjectAuthMethods(ctx context.Context, tx pgx.Tx, projectID string, methods []string) error {
	const insertMethod = `
		INSERT INTO project_auth_methods (project_id, method)
		VALUES ($1::uuid, $2)
		ON CONFLICT (project_id, method) DO NOTHING`

	for _, method := range methods {
		if _, err := tx.Exec(ctx, insertMethod, projectID, method); err != nil {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == "23514" {
				return ErrInvalidAuthMethod
			}
			return fmt.Errorf("insert project auth method %q: %w", method, err)
		}
	}
	return nil
}

func loadProjectAuthMethods(ctx context.Context, tx pgx.Tx, projectID string) ([]string, error) {
	rows, err := tx.Query(ctx,
		`SELECT method FROM project_auth_methods WHERE project_id = $1::uuid ORDER BY method`,
		projectID,
	)
	if err != nil {
		return nil, fmt.Errorf("load project auth methods: %w", err)
	}
	defer rows.Close()

	methods := make([]string, 0)
	for rows.Next() {
		var m string
		if err := rows.Scan(&m); err != nil {
			return nil, fmt.Errorf("scan project auth method: %w", err)
		}
		methods = append(methods, m)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate project auth methods: %w", err)
	}
	return methods, nil
}
