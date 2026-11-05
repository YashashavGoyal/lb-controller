package usecase

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lb/control-plane/internal/adapter/caddy"
	"github.com/lb/control-plane/internal/domain"
)

// applyTimeout bounds one change end to end. Once a change starts it runs to completion even if
// the API client disconnects, so a change is either fully published or not at all.
const applyTimeout = 30 * time.Second

type CaddyRepository interface {
	WithTx(ctx context.Context, fn func(ctx context.Context) error) error
	SaveRouteWithTx(ctx context.Context, route *domain.CaddyRoute) error
	GetRouteByID(ctx context.Context, id string) (*domain.CaddyRoute, error)
	ListAllActiveRoutes(ctx context.Context) ([]domain.CaddyRoute, error)
	DeleteRoute(ctx context.Context, id string) error
	NextRevisionNumber(ctx context.Context) (int64, error)
	SaveRevision(ctx context.Context, rev *domain.ConfigRevision) error
	LatestRevision(ctx context.Context) (*domain.ConfigRevision, error)
	ListRevisions(ctx context.Context, limit int) ([]domain.ConfigRevision, error)
	Ping(ctx context.Context) error
}

// ConfigValidator checks a compiled config the way a data-plane pod would load it.
type ConfigValidator interface {
	Validate(cfgJSON []byte) error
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

type CaddyService struct {
	repo      CaddyRepository
	compiler  *caddy.Compiler
	validator ConfigValidator
	pods      *podTracker

	// mu serializes every change, so each revision is compiled from the latest state.
	// This assumes a single controller replica.
	mu sync.Mutex

	// current is the newest published revision, served to pods from memory.
	current atomic.Pointer[domain.ConfigRevision]
}

// NewCaddyService builds the service. pollInterval is how often pods fetch config;
// it decides when a pod counts as stale.
func NewCaddyService(repo CaddyRepository, compiler *caddy.Compiler, validator ConfigValidator, pollInterval time.Duration) *CaddyService {
	return &CaddyService{
		repo:      repo,
		compiler:  compiler,
		validator: validator,
		pods:      newPodTracker(pollInterval),
	}
}

// CreateRoute validates and saves a route and publishes the new config revision.
// Nothing is saved if the resulting config would not load in Caddy.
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

	slog.Info("Published config", "trigger", "create", "route_id", route.ID, "domains", route.Domains)
	return route, nil
}

// UpdateRoute replaces an existing route. If the resulting config would not load, nothing changes.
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

	slog.Info("Published config", "trigger", trigger, "route_id", id, "domains", updated.Domains)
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

// DeleteRoute removes a route and publishes the new config revision.
func (s *CaddyService) DeleteRoute(ctx context.Context, id string) error {
	err := s.apply(ctx, "delete", "", func(ctx context.Context) error {
		return s.repo.DeleteRoute(ctx, id)
	})
	if err != nil {
		return err
	}
	slog.Info("Published config", "trigger", "delete", "route_id", id)
	return nil
}

// ListRevisions returns recent published revisions, newest first.
func (s *CaddyService) ListRevisions(ctx context.Context, limit int) ([]domain.ConfigRevision, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	return s.repo.ListRevisions(ctx, limit)
}

// PreviewCaddyConfig returns the config pods should be running: the newest published revision.
func (s *CaddyService) PreviewCaddyConfig(ctx context.Context) ([]byte, error) {
	if rev := s.current.Load(); rev != nil {
		return []byte(rev.CompiledJSON), nil
	}
	return nil, fmt.Errorf("%w: no config has been published yet", domain.ErrNotFound)
}

// Init loads the newest published revision at startup. If none exists, or the stored routes
// now compile differently (for example after a controller upgrade), it publishes a fresh one.
func (s *CaddyService) Init(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, applyTimeout)
	defer cancel()

	s.mu.Lock()
	defer s.mu.Unlock()

	latest, err := s.repo.LatestRevision(ctx)
	if err != nil && !errors.Is(err, domain.ErrNotFound) {
		return err
	}
	if latest != nil {
		// Serve the stored revision right away, even if a fresh one is needed below.
		s.current.Store(latest)

		routes, err := s.repo.ListAllActiveRoutes(ctx)
		if err != nil {
			return err
		}
		recompiled, err := s.compiler.CompileJSON(routes, latest.RevisionNumber)
		if err != nil {
			return err
		}
		if sameJSON(recompiled, []byte(latest.CompiledJSON)) {
			slog.Info("Serving published config", "revision", latest.RevisionNumber)
			return nil
		}
	}

	var published *domain.ConfigRevision
	err = s.repo.WithTx(ctx, func(txCtx context.Context) error {
		routes, err := s.repo.ListAllActiveRoutes(txCtx)
		if err != nil {
			return err
		}
		published, err = s.publish(txCtx, "startup", routes)
		return err
	})
	if err != nil {
		return err
	}
	s.current.Store(published)
	slog.Info("Published config", "trigger", "startup", "revision", published.RevisionNumber)
	return nil
}

// CurrentRevision returns the newest published revision, or nil before the first one.
func (s *CaddyService) CurrentRevision() *domain.ConfigRevision {
	return s.current.Load()
}

// Ready reports whether the database is reachable.
func (s *CaddyService) Ready(ctx context.Context) error {
	if err := s.repo.Ping(ctx); err != nil {
		return fmt.Errorf("database: %w", err)
	}
	return nil
}

// apply runs mutate, compiles the resulting state, validates it and saves it as a new
// revision, all in one database transaction. Pods only ever see committed, valid revisions.
// routeID names the route being written, for the duplicate-host check ("" for deletes).
func (s *CaddyService) apply(ctx context.Context, trigger, routeID string, mutate func(ctx context.Context) error) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), applyTimeout)
	defer cancel()

	s.mu.Lock()
	defer s.mu.Unlock()

	var published *domain.ConfigRevision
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
		published, err = s.publish(txCtx, trigger, routes)
		return err
	})
	if err != nil {
		return err
	}

	s.current.Store(published)
	return nil
}

// publish compiles routes into the next revision, validates it and saves it inside txCtx.
func (s *CaddyService) publish(txCtx context.Context, trigger string, routes []domain.CaddyRoute) (*domain.ConfigRevision, error) {
	number, err := s.repo.NextRevisionNumber(txCtx)
	if err != nil {
		return nil, err
	}
	compiled, err := s.compiler.CompileJSON(routes, number)
	if err != nil {
		return nil, fmt.Errorf("compilation failed: %w", err)
	}
	if err := s.validator.Validate(compiled); err != nil {
		slog.Warn("Config failed validation, not publishing", "trigger", trigger, "error", err)
		return nil, err
	}

	rev := &domain.ConfigRevision{
		ID:             generateID("rev"),
		RevisionNumber: number,
		Trigger:        trigger,
		CompiledJSON:   string(compiled),
		CaddyStatus:    domain.RevisionPublished,
		AppliedAt:      time.Now().UTC(),
	}
	if err := s.repo.SaveRevision(txCtx, rev); err != nil {
		return nil, err
	}
	return rev, nil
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
