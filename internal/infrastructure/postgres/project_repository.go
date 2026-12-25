package postgres

import (
	"context"
	"errors"
	"fmt"

	"github.com/Achiket123/auth-service/internal/domain"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

//

// CreateProject inserts a new project and its selected auth methods in a single transaction.
func (s *Store) CreateProject(ctx context.Context, ownerID, name string, authMethods []string) (*domain.Project, error) {
	if len(authMethods) == 0 {
		return nil, domain.ErrAuthMethodRequired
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

	var p domain.Project
	err = tx.QueryRow(ctx, insertProject, ownerID, name).Scan(
		&p.ID, &p.OwnerID, &p.Name, &p.CreatedAt, &p.UpdatedAt,
	)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23503" {
			return nil, domain.ErrOwnerNotFound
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
func (s *Store) ListProjectsByOwner(ctx context.Context, ownerID string) ([]*domain.Project, error) {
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

	projects := make([]*domain.Project, 0)
	for rows.Next() {
		var p domain.Project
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
func (s *Store) GetProjectByOwner(ctx context.Context, projectID, ownerID string) (*domain.Project, error) {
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

	var p domain.Project
	err := s.pool.QueryRow(ctx, query, projectID, ownerID).Scan(
		&p.ID, &p.OwnerID, &p.Name, &p.AuthMethods, &p.CreatedAt, &p.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, domain.ErrNotFound
		}
		return nil, fmt.Errorf("get project: %w", err)
	}
	if p.AuthMethods == nil {
		p.AuthMethods = []string{}
	}
	return &p, nil
}

// UpdateProject updates a project's name and/or selected auth methods atomically.
// Only the current owner may update the project; non-owners receive domain.ErrNotFound.
func (s *Store) UpdateProject(ctx context.Context, projectID, ownerID string, name *string, authMethods []string) (*domain.Project, error) {
	if authMethods != nil && len(authMethods) == 0 {
		return nil, domain.ErrAuthMethodRequired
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
			return nil, domain.ErrNotFound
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

	var p domain.Project
	err = tx.QueryRow(ctx,
		`UPDATE projects
		 SET name = $1, updated_at = NOW()
		 WHERE id = $2::uuid AND owner_id = $3::uuid
		 RETURNING id::text, owner_id::text, name, created_at, updated_at`,
		newName, projectID, ownerID,
	).Scan(&p.ID, &p.OwnerID, &p.Name, &p.CreatedAt, &p.UpdatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, domain.ErrNotFound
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
// are removed via ON DELETE CASCADE. Returns domain.ErrNotFound if missing or not owned.
func (s *Store) DeleteProject(ctx context.Context, projectID, ownerID string) error {
	tag, err := s.pool.Exec(ctx,
		`DELETE FROM projects WHERE id = $1::uuid AND owner_id = $2::uuid`,
		projectID, ownerID,
	)
	if err != nil {
		return fmt.Errorf("delete project: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrNotFound
	}
	return nil
}

// TransferProject atomically transfers ownership of projectID from currentOwnerID to the user
// identified by newOwnerEmail. Ownership is checked first so non-owners receive domain.ErrNotFound.
func (s *Store) TransferProject(ctx context.Context, projectID, currentOwnerID, newOwnerEmail string) (*domain.Project, error) {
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
			return nil, domain.ErrNotFound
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
			return nil, domain.ErrTargetOwnerNotFound
		}
		return nil, fmt.Errorf("lookup target owner: %w", err)
	}

	if newOwnerID == currentOwnerID {
		return nil, domain.ErrSelfTransfer
	}

	var p domain.Project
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
			return nil, domain.ErrTargetOwnerNotFound
		}
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, domain.ErrNotFound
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
				return domain.ErrInvalidAuthMethod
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
