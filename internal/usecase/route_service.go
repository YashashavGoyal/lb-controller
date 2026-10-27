package usecase

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log/slog"
	"time"

	"github.com/lb/control-plane/internal/adapter/caddy"
	"github.com/lb/control-plane/internal/domain"
)

type CaddyRepository interface {
	SaveRouteWithTx(ctx context.Context, route *domain.CaddyRoute) error
	GetRouteByID(ctx context.Context, id string) (*domain.CaddyRoute, error)
	ListAllActiveRoutes(ctx context.Context) ([]domain.CaddyRoute, error)
	DeleteRoute(ctx context.Context, id string) error
	SaveRevision(ctx context.Context, rev *domain.ConfigRevision) error
}

type CaddyClient interface {
	PushConfig(ctx context.Context, jsonData []byte) error
	Ping(ctx context.Context) error
}

type CreateRouteRequest struct {
	Name            string                 `json:"name"`
	Domains         []string               `json:"domains"`
	ListenPorts     []string               `json:"listen_ports,omitempty"`
	SelectionPolicy string                 `json:"selection_policy"` // "round_robin", "least_conn", "ip_hash"
	Targets         []domain.UpstreamTarget `json:"targets"`
	WAF             WAFConfigRequest       `json:"waf"`
}

type WAFConfigRequest struct {
	EngineMode       domain.WAFEngineMode `json:"engine_mode"`      // "On", "DetectionOnly", "Off"
	EnableCRS        bool                 `json:"enable_crs"`        // OWASP CRS toggle
	CustomDirectives string               `json:"custom_directives"` // Raw SecLang rules
}

type CaddyService struct {
	repo     CaddyRepository
	client   CaddyClient
	compiler *caddy.Compiler
}

func NewCaddyService(repo CaddyRepository, client CaddyClient, compiler *caddy.Compiler) *CaddyService {
	return &CaddyService{
		repo:     repo,
		client:   client,
		compiler: compiler,
	}
}

// CreateRoute validates, persists to Neon DB, compiles Caddy JSON, and pushes to Caddy.
// If Caddy rejects the payload, rolls back state and returns Caddy's exact error string.
func (s *CaddyService) CreateRoute(ctx context.Context, req CreateRouteRequest) (*domain.CaddyRoute, error) {
	routeID := generateID("route")
	poolID := generateID("pool")
	wafID := generateID("waf")

	for i := range req.Targets {
		if req.Targets[i].ID == "" {
			req.Targets[i].ID = generateID("tgt")
		}
		if req.Targets[i].Weight == 0 {
			req.Targets[i].Weight = 100
		}
		req.Targets[i].PoolID = poolID
	}

	if req.SelectionPolicy == "" {
		req.SelectionPolicy = "round_robin"
	}
	if len(req.ListenPorts) == 0 {
		req.ListenPorts = []string{":80", ":443"}
	}
	if req.WAF.EngineMode == "" {
		req.WAF.EngineMode = domain.WAFModeOn
	}

	route := &domain.CaddyRoute{
		ID:          routeID,
		Name:        req.Name,
		Domains:     req.Domains,
		ListenPorts: req.ListenPorts,
		IsActive:    true,
		Pool: domain.UpstreamPool{
			ID:              poolID,
			RouteID:         routeID,
			Name:            fmt.Sprintf("%s-pool", req.Name),
			SelectionPolicy: req.SelectionPolicy,
			Targets:         req.Targets,
		},
		WAF: domain.WAFPolicy{
			ID:               wafID,
			RouteID:          routeID,
			EngineMode:       req.WAF.EngineMode,
			EnableCRS:        req.WAF.EnableCRS,
			CustomDirectives: req.WAF.CustomDirectives,
			CreatedAt:        time.Now().UTC(),
			UpdatedAt:        time.Now().UTC(),
		},
		CreatedAt: time.Now().UTC(),
		UpdatedAt: time.Now().UTC(),
	}

	// 1. Domain Validation
	if err := route.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %v", domain.ErrInvalidInput, err)
	}

	// 2. Save inside DB Transaction
	if err := s.repo.SaveRouteWithTx(ctx, route); err != nil {
		return nil, fmt.Errorf("database transaction failed: %w", err)
	}

	// 3. In-Memory Compilation: serialize all active routes into Caddy JSON
	compiledJSON, err := s.compileCurrentState(ctx)
	if err != nil {
		_ = s.repo.DeleteRoute(ctx, route.ID) // Rollback
		return nil, fmt.Errorf("compilation failed: %w", err)
	}

	// 4. Atomic Push to Caddy Admin API
	pushErr := s.client.PushConfig(ctx, compiledJSON)
	revision := &domain.ConfigRevision{
		ID:           generateID("rev"),
		CompiledJSON: string(compiledJSON),
		AppliedAt:    time.Now().UTC(),
	}

	if pushErr != nil {
		// Roll back DB record!
		slog.Error("Caddy rejected configuration. Rolling back DB transaction...", "error", pushErr)
		_ = s.repo.DeleteRoute(ctx, route.ID)

		revision.CaddyStatus = "REJECTED"
		revision.CaddyError = pushErr.Error()
		_ = s.repo.SaveRevision(ctx, revision)

		return nil, fmt.Errorf("caddy sync rejected: %w", pushErr)
	}

	revision.CaddyStatus = "APPLIED"
	_ = s.repo.SaveRevision(ctx, revision)
	slog.Info("Successfully applied dynamic Caddy config with Coraza WAF", "route_id", route.ID, "domains", route.Domains)

	return route, nil
}

// GetRoute returns a single route by ID.
func (s *CaddyService) GetRoute(ctx context.Context, id string) (*domain.CaddyRoute, error) {
	return s.repo.GetRouteByID(ctx, id)
}

// ListRoutes returns all active configured routes.
func (s *CaddyService) ListRoutes(ctx context.Context) ([]domain.CaddyRoute, error) {
	return s.repo.ListAllActiveRoutes(ctx)
}

// DeleteRoute removes a route and synchronizes Caddy.
func (s *CaddyService) DeleteRoute(ctx context.Context, id string) error {
	route, err := s.repo.GetRouteByID(ctx, id)
	if err != nil {
		return err
	}

	if err := s.repo.DeleteRoute(ctx, id); err != nil {
		return err
	}

	compiledJSON, err := s.compileCurrentState(ctx)
	if err != nil {
		// Restore if compile fails
		_ = s.repo.SaveRouteWithTx(ctx, route)
		return err
	}

	if err := s.client.PushConfig(ctx, compiledJSON); err != nil {
		_ = s.repo.SaveRouteWithTx(ctx, route) // Rollback delete
		return fmt.Errorf("caddy teardown rejected: %w", err)
	}

	return nil
}

// PreviewCaddyConfig returns the compiled Caddy JSON representation of current DB state.
func (s *CaddyService) PreviewCaddyConfig(ctx context.Context) ([]byte, error) {
	return s.compileCurrentState(ctx)
}

// SyncAll forces recompilation and re-push of all active routes to Caddy.
func (s *CaddyService) SyncAll(ctx context.Context) error {
	compiledJSON, err := s.compileCurrentState(ctx)
	if err != nil {
		return err
	}
	return s.client.PushConfig(ctx, compiledJSON)
}

func (s *CaddyService) compileCurrentState(ctx context.Context) ([]byte, error) {
	routes, err := s.repo.ListAllActiveRoutes(ctx)
	if err != nil {
		return nil, err
	}
	return s.compiler.CompileJSON(routes)
}

func generateID(prefix string) string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return fmt.Sprintf("%s-%s", prefix, hex.EncodeToString(b))
}
