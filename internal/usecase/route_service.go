package usecase

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"reflect"
	"strings"
	"sync"
	"time"

	"github.com/lb/control-plane/internal/adapter/caddy"
	"github.com/lb/control-plane/internal/domain"
)

// applyTimeout bounds one change end to end. Once a change starts it runs to completion even if
// the API client disconnects, so the database and Caddy are never left half-updated.
const applyTimeout = 30 * time.Second

type CaddyRepository interface {
	WithTx(ctx context.Context, fn func(ctx context.Context) error) error
	SaveRouteWithTx(ctx context.Context, route *domain.CaddyRoute) error
	GetRouteByID(ctx context.Context, id string) (*domain.CaddyRoute, error)
	ListAllActiveRoutes(ctx context.Context) ([]domain.CaddyRoute, error)
	DeleteRoute(ctx context.Context, id string) error
	SaveRevision(ctx context.Context, rev *domain.ConfigRevision) error
	ListRevisions(ctx context.Context, limit int) ([]domain.ConfigRevision, error)
	Ping(ctx context.Context) error
}

type CaddyClient interface {
	PushConfig(ctx context.Context, jsonData []byte) error
	GetConfig(ctx context.Context) ([]byte, error)
	Ping(ctx context.Context) error
}

type CreateRouteRequest struct {
	Name            string                  `json:"name"`
	Domains         []string                `json:"domains"`
	ListenPorts     []string                `json:"listen_ports,omitempty"`
	SelectionPolicy string                  `json:"selection_policy"` // see domain.SelectionPolicies
	Targets         []domain.UpstreamTarget `json:"targets"`
	WAF             WAFConfigRequest        `json:"waf"`
}

type WAFConfigRequest struct {
	EngineMode       domain.WAFEngineMode `json:"engine_mode"`          // "On", "DetectionOnly", "Off"
	EnableCRS        *bool                `json:"enable_crs,omitempty"` // OWASP CRS toggle, defaults to true
	CustomDirectives string               `json:"custom_directives"`    // Raw SecLang rules
}

// PatchRouteRequest changes only the fields that are present. An empty "domains" list
// turns the route into a catch-all.
type PatchRouteRequest struct {
	Name            *string                  `json:"name,omitempty"`
	Domains         *[]string                `json:"domains,omitempty"`
	ListenPorts     *[]string                `json:"listen_ports,omitempty"`
	SelectionPolicy *string                  `json:"selection_policy,omitempty"`
	Targets         *[]domain.UpstreamTarget `json:"targets,omitempty"`
	WAF             *WAFPatchRequest         `json:"waf,omitempty"`
}

type WAFPatchRequest struct {
	EngineMode       *domain.WAFEngineMode `json:"engine_mode,omitempty"`
	EnableCRS        *bool                 `json:"enable_crs,omitempty"`
	CustomDirectives *string               `json:"custom_directives,omitempty"`
}

// SyncStatus reports whether Caddy was running the desired config at the last check.
type SyncStatus struct {
	InSync    bool      `json:"in_sync"`
	CheckedAt time.Time `json:"checked_at,omitempty"`
	Error     string    `json:"error,omitempty"`
}

type CaddyService struct {
	repo     CaddyRepository
	client   CaddyClient
	compiler *caddy.Compiler

	// mu serializes every change and reconcile, so compile-then-push always sees the latest state.
	// This assumes a single controller replica.
	mu sync.Mutex

	statusMu sync.RWMutex
	status   SyncStatus
}

func NewCaddyService(repo CaddyRepository, client CaddyClient, compiler *caddy.Compiler) *CaddyService {
	return &CaddyService{
		repo:     repo,
		client:   client,
		compiler: compiler,
	}
}

// CreateRoute validates and saves a route, then pushes the full config to Caddy.
// The database change commits only if Caddy accepts the config.
func (s *CaddyService) CreateRoute(ctx context.Context, req CreateRouteRequest) (*domain.CaddyRoute, error) {
	route, err := buildRoute(generateID("route"), req, nil)
	if err != nil {
		return nil, err
	}

	err = s.apply(ctx, "create", route.ID, func(ctx context.Context) error {
		return s.repo.SaveRouteWithTx(ctx, route)
	})
	if err != nil {
		return nil, err
	}

	slog.Info("Applied Caddy config with Coraza WAF", "trigger", "create", "route_id", route.ID, "domains", route.Domains)
	return route, nil
}

// UpdateRoute replaces an existing route. If Caddy rejects the result, nothing changes.
func (s *CaddyService) UpdateRoute(ctx context.Context, id string, req CreateRouteRequest) (*domain.CaddyRoute, error) {
	return s.replaceRoute(ctx, "update", id, func(*domain.CaddyRoute) CreateRouteRequest { return req })
}

// PatchRoute changes only the fields present in req, merging with the stored route.
func (s *CaddyService) PatchRoute(ctx context.Context, id string, req PatchRouteRequest) (*domain.CaddyRoute, error) {
	return s.replaceRoute(ctx, "patch", id, func(existing *domain.CaddyRoute) CreateRouteRequest {
		return mergePatch(existing, req)
	})
}

// replaceRoute reads the stored route and writes its replacement in the same transaction,
// so concurrent updates cannot overwrite each other with stale data.
func (s *CaddyService) replaceRoute(ctx context.Context, trigger, id string, next func(existing *domain.CaddyRoute) CreateRouteRequest) (*domain.CaddyRoute, error) {
	var updated *domain.CaddyRoute
	err := s.apply(ctx, trigger, id, func(ctx context.Context) error {
		existing, err := s.repo.GetRouteByID(ctx, id)
		if err != nil {
			return err
		}
		updated, err = buildRoute(id, next(existing), existing)
		if err != nil {
			return err
		}
		return s.repo.SaveRouteWithTx(ctx, updated)
	})
	if err != nil {
		return nil, err
	}

	slog.Info("Applied Caddy config with Coraza WAF", "trigger", trigger, "route_id", id, "domains", updated.Domains)
	return updated, nil
}

func mergePatch(existing *domain.CaddyRoute, req PatchRouteRequest) CreateRouteRequest {
	enableCRS := existing.WAF.EnableCRS
	merged := CreateRouteRequest{
		Name:            existing.Name,
		Domains:         existing.Domains,
		ListenPorts:     existing.ListenPorts,
		SelectionPolicy: existing.Pool.SelectionPolicy,
		Targets:         existing.Pool.Targets,
		WAF: WAFConfigRequest{
			EngineMode:       existing.WAF.EngineMode,
			EnableCRS:        &enableCRS,
			CustomDirectives: existing.WAF.CustomDirectives,
		},
	}

	if req.Name != nil {
		merged.Name = *req.Name
	}
	if req.Domains != nil {
		merged.Domains = *req.Domains
	}
	if req.ListenPorts != nil {
		merged.ListenPorts = *req.ListenPorts
	}
	if req.SelectionPolicy != nil {
		merged.SelectionPolicy = *req.SelectionPolicy
	}
	if req.Targets != nil {
		merged.Targets = *req.Targets
	}
	if req.WAF != nil {
		if req.WAF.EngineMode != nil {
			merged.WAF.EngineMode = *req.WAF.EngineMode
		}
		if req.WAF.EnableCRS != nil {
			merged.WAF.EnableCRS = req.WAF.EnableCRS
		}
		if req.WAF.CustomDirectives != nil {
			merged.WAF.CustomDirectives = *req.WAF.CustomDirectives
		}
	}
	return merged
}

// GetRoute returns a single route by ID.
func (s *CaddyService) GetRoute(ctx context.Context, id string) (*domain.CaddyRoute, error) {
	return s.repo.GetRouteByID(ctx, id)
}

// ListRoutes returns all active configured routes.
func (s *CaddyService) ListRoutes(ctx context.Context) ([]domain.CaddyRoute, error) {
	return s.repo.ListAllActiveRoutes(ctx)
}

// DeleteRoute removes a route and synchronizes Caddy. If Caddy rejects the result, the route stays.
func (s *CaddyService) DeleteRoute(ctx context.Context, id string) error {
	err := s.apply(ctx, "delete", "", func(ctx context.Context) error {
		return s.repo.DeleteRoute(ctx, id)
	})
	if err != nil {
		return err
	}
	slog.Info("Applied Caddy config with Coraza WAF", "trigger", "delete", "route_id", id)
	return nil
}

// ListRevisions returns recent config pushes, newest first.
func (s *CaddyService) ListRevisions(ctx context.Context, limit int) ([]domain.ConfigRevision, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	return s.repo.ListRevisions(ctx, limit)
}

// PreviewCaddyConfig returns the compiled Caddy JSON representation of current DB state.
func (s *CaddyService) PreviewCaddyConfig(ctx context.Context) ([]byte, error) {
	return s.compileCurrentState(ctx)
}

// SyncAll forces recompilation and re-push of all active routes to Caddy.
func (s *CaddyService) SyncAll(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), applyTimeout)
	defer cancel()

	s.mu.Lock()
	defer s.mu.Unlock()

	compiled, err := s.compileCurrentState(ctx)
	if err != nil {
		return err
	}
	pushErr := s.client.PushConfig(ctx, compiled)
	s.recordRevision(ctx, "sync", compiled, pushErr)
	s.setStatus(pushErr)
	return pushErr
}

// Reconcile pushes the desired config if Caddy is running anything else,
// for example after the Caddy pod restarted and loaded its bootstrap config.
func (s *CaddyService) Reconcile(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	desired, err := s.compileCurrentState(ctx)
	if err != nil {
		return err
	}

	running, err := s.client.GetConfig(ctx)
	if err != nil {
		s.setStatus(err)
		return err
	}
	if sameJSON(desired, running) {
		s.setStatus(nil)
		return nil
	}

	slog.Warn("Caddy config drifted from desired state, re-pushing")
	pushErr := s.client.PushConfig(ctx, desired)
	if pushErr == nil {
		// Only successful re-pushes are recorded, so a down Caddy does not flood the revision log.
		s.recordRevision(ctx, "reconcile", desired, nil)
	}
	s.setStatus(pushErr)
	return pushErr
}

// RunReconciler reconciles once immediately and then every interval until ctx is done.
func (s *CaddyService) RunReconciler(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		rctx, cancel := context.WithTimeout(ctx, applyTimeout)
		if err := s.Reconcile(rctx); err != nil && ctx.Err() == nil {
			slog.Error("Caddy reconcile failed", "error", err)
		}
		cancel()

		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// Ready reports whether both the database and the Caddy admin API are reachable.
func (s *CaddyService) Ready(ctx context.Context) error {
	if err := s.repo.Ping(ctx); err != nil {
		return fmt.Errorf("database: %w", err)
	}
	if err := s.client.Ping(ctx); err != nil {
		return fmt.Errorf("caddy admin api: %w", err)
	}
	return nil
}

func (s *CaddyService) SyncStatus() SyncStatus {
	s.statusMu.RLock()
	defer s.statusMu.RUnlock()
	return s.status
}

// apply runs mutate, compiles the resulting state and pushes it to Caddy, all inside one
// database transaction. The transaction commits only if Caddy accepts the config.
// routeID names the route being written, for the duplicate-host check ("" for deletes).
func (s *CaddyService) apply(ctx context.Context, trigger, routeID string, mutate func(ctx context.Context) error) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), applyTimeout)
	defer cancel()

	s.mu.Lock()
	defer s.mu.Unlock()

	pushed := false
	err := s.repo.WithTx(ctx, func(txCtx context.Context) error {
		if err := mutate(txCtx); err != nil {
			return err
		}

		routes, err := s.repo.ListAllActiveRoutes(txCtx)
		if err != nil {
			return err
		}
		if err := checkHostConflicts(routes, routeID); err != nil {
			return err
		}
		compiled, err := s.compiler.CompileJSON(routes)
		if err != nil {
			return fmt.Errorf("compilation failed: %w", err)
		}

		pushErr := s.client.PushConfig(ctx, compiled)
		s.recordRevision(ctx, trigger, compiled, pushErr)
		if pushErr != nil {
			slog.Error("Caddy did not apply configuration, rolling back", "trigger", trigger, "error", pushErr)
			return pushErr
		}
		pushed = true
		return nil
	})

	if err != nil && pushed {
		// Caddy took the new config but the commit failed. Mark drift; the reconciler restores the committed state.
		slog.Error("Database commit failed after Caddy applied config", "trigger", trigger, "error", err)
		s.setStatus(fmt.Errorf("commit failed after push: %w", err))
	} else if pushed {
		s.setStatus(nil)
	}
	return err
}

func (s *CaddyService) compileCurrentState(ctx context.Context) ([]byte, error) {
	routes, err := s.repo.ListAllActiveRoutes(ctx)
	if err != nil {
		return nil, err
	}
	return s.compiler.CompileJSON(routes)
}

func (s *CaddyService) recordRevision(ctx context.Context, trigger string, compiled []byte, pushErr error) {
	rev := &domain.ConfigRevision{
		ID:           generateID("rev"),
		Trigger:      trigger,
		CompiledJSON: string(compiled),
		CaddyStatus:  "APPLIED",
		AppliedAt:    time.Now().UTC(),
	}
	if pushErr != nil {
		rev.CaddyStatus = "REJECTED"
		rev.CaddyError = pushErr.Error()
	}
	// ctx here never carries the transaction, so the revision survives a rollback.
	if err := s.repo.SaveRevision(ctx, rev); err != nil {
		slog.Error("Failed to record config revision", "trigger", trigger, "error", err)
	}
}

func (s *CaddyService) setStatus(err error) {
	s.statusMu.Lock()
	defer s.statusMu.Unlock()
	s.status = SyncStatus{InSync: err == nil, CheckedAt: time.Now().UTC()}
	if err != nil {
		s.status.Error = err.Error()
	}
}

// buildRoute turns a request into a normalized, validated route. existing is nil on create.
func buildRoute(id string, req CreateRouteRequest, existing *domain.CaddyRoute) (*domain.CaddyRoute, error) {
	now := time.Now().UTC()
	route := &domain.CaddyRoute{
		ID:          id,
		Name:        req.Name,
		Domains:     req.Domains,
		ListenPorts: req.ListenPorts,
		IsActive:    true,
		Pool: domain.UpstreamPool{
			ID:              generateID("pool"),
			RouteID:         id,
			SelectionPolicy: strings.TrimSpace(req.SelectionPolicy),
			Targets:         append([]domain.UpstreamTarget(nil), req.Targets...),
		},
		WAF: domain.WAFPolicy{
			ID:               generateID("waf"),
			RouteID:          id,
			EngineMode:       req.WAF.EngineMode,
			EnableCRS:        req.WAF.EnableCRS == nil || *req.WAF.EnableCRS,
			CustomDirectives: req.WAF.CustomDirectives,
			CreatedAt:        now,
			UpdatedAt:        now,
		},
		CreatedAt: now,
		UpdatedAt: now,
	}

	if existing != nil {
		route.IsActive = existing.IsActive
		route.CreatedAt = existing.CreatedAt
		route.WAF.CreatedAt = existing.WAF.CreatedAt
		if existing.Pool.ID != "" {
			route.Pool.ID = existing.Pool.ID
		}
		if existing.WAF.ID != "" {
			route.WAF.ID = existing.WAF.ID
		}
	}

	route.Normalize()
	route.Pool.Name = fmt.Sprintf("%s-pool", route.Name)
	for i := range route.Pool.Targets {
		if route.Pool.Targets[i].ID == "" {
			route.Pool.Targets[i].ID = generateID("tgt")
		}
		route.Pool.Targets[i].PoolID = route.Pool.ID
	}

	if err := route.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %v", domain.ErrInvalidInput, err)
	}
	return route, nil
}

// checkHostConflicts fails if routeID claims a host and port that another active route already serves.
func checkHostConflicts(routes []domain.CaddyRoute, routeID string) error {
	if routeID == "" {
		return nil
	}
	owner := make(map[string]domain.CaddyRoute)
	for _, r := range routes {
		for _, key := range r.HostKeys() {
			prev, taken := owner[key]
			if taken && (prev.ID == routeID || r.ID == routeID) {
				other := prev
				if prev.ID == routeID {
					other = r
				}
				return fmt.Errorf("%w: %s is already served by route %q (%s)", domain.ErrConflict, key, other.Name, other.ID)
			}
			owner[key] = r
		}
	}
	return nil
}

// sameJSON compares two JSON documents structurally, ignoring formatting and key order.
func sameJSON(a, b []byte) bool {
	var va, vb any
	if err := json.NewDecoder(bytes.NewReader(a)).Decode(&va); err != nil {
		return false
	}
	if err := json.NewDecoder(bytes.NewReader(b)).Decode(&vb); err != nil {
		return false
	}
	return reflect.DeepEqual(va, vb)
}

func generateID(prefix string) string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return fmt.Sprintf("%s-%s", prefix, hex.EncodeToString(b))
}
