package postgres

import (
	"context"
	"fmt"

	"github.com/Achiket123/auth-service/internal/application"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	_ application.HealthChecker          = (*Store)(nil)
	_ application.UserRepository         = (*Store)(nil)
	_ application.RefreshTokenRepository = (*Store)(nil)
	_ application.SessionRepository      = (*Store)(nil)
	_ application.AuthTokenRepository    = (*Store)(nil)
	_ application.ProjectRepository      = (*Store)(nil)
	_ application.APIKeyRepository       = (*Store)(nil)
	_ application.AuditRepository        = (*Store)(nil)
)

// Store implements persistence and health check ports backed by PostgreSQL via pgxpool.
type Store struct {
	pool *pgxpool.Pool
}

// New connects to PostgreSQL and verifies connectivity.
func New(ctx context.Context, databaseURL string) (*Store, error) {
	pool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		return nil, fmt.Errorf("create pgx pool: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping postgres: %w", err)
	}
	return &Store{pool: pool}, nil
}

// Close closes the underlying connection pool.
func (s *Store) Close() {
	s.pool.Close()
}

// Ping verifies database connectivity.
func (s *Store) Ping(ctx context.Context) error {
	return s.pool.Ping(ctx)
}
