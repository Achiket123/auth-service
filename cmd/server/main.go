package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Achiket123/auth-service/internal/application"
	"github.com/Achiket123/auth-service/internal/config"
	"github.com/Achiket123/auth-service/internal/domain"
	"github.com/Achiket123/auth-service/internal/infrastructure/googleoauth"
	"github.com/Achiket123/auth-service/internal/infrastructure/mailer"
	"github.com/Achiket123/auth-service/internal/infrastructure/postgres"
	"github.com/Achiket123/auth-service/internal/infrastructure/security"
	"github.com/Achiket123/auth-service/internal/interfaces/httpapi"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	cfg, err := config.Load()
	if err != nil {
		logger.Error("configuration error", "error", err)
		os.Exit(1)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	db, err := postgres.New(ctx, cfg.DatabaseURL)
	cancel()
	if err != nil {
		logger.Error("database connection error", "error", err)
		os.Exit(1)
	}
	defer db.Close()

	hasher := security.NewPasswordHasher(security.Argon2Params{
		Memory:      cfg.Argon2.Memory,
		Iterations:  cfg.Argon2.Iterations,
		Parallelism: cfg.Argon2.Parallelism,
		SaltLength:  cfg.Argon2.SaltLength,
		KeyLength:   cfg.Argon2.KeyLength,
	})
	accessTokens := security.NewJWTService(cfg.JWTSecret)
	tokenGen := security.NewTokenGenerator()
	apiKeyGen := security.NewAPIKeyGenerator()

	var googleClient application.GoogleOAuthClient
	if cfg.GoogleEnabled() {
		googleClient = googleoauth.NewClient(cfg.GoogleClientID, cfg.GoogleClientSecret, cfg.GoogleRedirectURL)
	}

	authSvc := application.NewAuthService(application.AuthServiceDeps{
		Users:                db,
		Tokens:               db,
		AuthTokens:           db,
		Mailer:               mailer.NewLogMailer(logger),
		Hasher:               hasher,
		AccessTokens:         accessTokens,
		TokenGen:             tokenGen,
		IDGen:                tokenGen,
		Google:               googleClient,
		Audit:                db,
		MFA:                  db,
		TOTP:                 security.NewTOTPService(),
		AccessTokenTTL:       cfg.AccessTokenTTL,
		RefreshTokenTTL:      cfg.RefreshTokenTTL,
		VerificationTokenTTL: domain.EmailVerificationTokenTTL,
		PasswordResetTTL:     domain.PasswordResetTokenTTL,
		AppBaseURL:           cfg.AppBaseURL,
	})
	projectSvc := application.NewProjectService(db)
	apiKeySvc := application.NewAPIKeyService(db, apiKeyGen, db)
	sessionSvc := application.NewSessionService(db, db)
	auditSvc := application.NewAuditService(db)

	srv := httpapi.NewServer(authSvc, projectSvc, apiKeySvc, sessionSvc, auditSvc, db, logger,
		httpapi.WithRateLimitConfig(httpapi.RateLimitConfig{
			AuthRequestsPerWindow: cfg.AuthRateLimitRequests,
			AuthWindow:            cfg.AuthRateLimitWindow,
			LoginMaxFailures:      cfg.LoginMaxFailures,
			LoginFailureWindow:    cfg.LoginFailureWindow,
			LoginLockoutDuration:  cfg.LoginLockoutDuration,
		}),
	)
	httpServer := &http.Server{
		Addr:              ":" + cfg.Port,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("auth service listening", "port", cfg.Port, "google_oauth", cfg.GoogleEnabled())
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	sigCtx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	select {
	case err := <-errCh:
		if err != nil {
			logger.Error("server error", "error", err)
			os.Exit(1)
		}
	case <-sigCtx.Done():
		logger.Info("shutting down server")
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer shutdownCancel()
		if err := httpServer.Shutdown(shutdownCtx); err != nil {
			logger.Error("graceful shutdown failed", "error", err)
		}
	}
}
