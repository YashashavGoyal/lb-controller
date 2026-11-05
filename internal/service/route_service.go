package service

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

	"github.com/lb/control-plane/internal/domain"
	"github.com/lb/control-plane/internal/repository"
)

// applyTimeout bounds one change end to end. Once a change starts it runs to completion even if
// the API client disconnects, so a change is either fully published or not at all.
const applyTimeout = 30 * time.Second

// revisionCheckInterval is how often an instance asks the database whether another instance
// published a newer revision. revisionCheckTimeout bounds that check, so pods are still served
// from memory quickly while the database is down.
const (
	revisionCheckInterval = time.Second
	revisionCheckTimeout  = 2 * time.Second
)

// RouteService owns the route lifecycle: every change is validated, compiled into a new
// config revision and published atomically with the data it was compiled from.
type RouteService struct {
	repo      repository.Repository
	compiler  ConfigCompiler
	validator ConfigValidator

	// mu serializes changes within this instance. Across instances, every change also takes the
	// database change lock (repo.LockChanges), so each revision is compiled from the latest state.
	mu sync.Mutex

	// current is the newest published revision this instance knows of, served to pods from memory.
	// It only ever moves forward; LatestRevision refreshes it from the database.
	current   atomic.Pointer[domain.ConfigRevision]
	checkedAt atomic.Int64 // unix nanos of the last database check for a newer revision
	refreshMu sync.Mutex   // one database check at a time
}

func NewRouteService(repo repository.Repository, compiler ConfigCompiler, validator ConfigValidator) *RouteService {
	return &RouteService{
		repo:      repo,
		compiler:  compiler,
		validator: validator,
	}
}

// CreateRoute validates and saves a route and publishes the new config revision.
// Nothing is saved if the resulting config would not load in Caddy.
func (s *RouteService) CreateRoute(ctx context.Context, req CreateRouteRequest) (*domain.CaddyRoute, error) {
	route, err := buildRoute(generateID("route"), req, nil)
	if err != nil {
		return nil, err
	}

	err = s.apply(ctx, "create", route.ID, func(ctx context.Context) error {
		return s.repo.SaveRoute(ctx, route)
	})
	if err != nil {
		return nil, err
	}

	slog.Info("Published config", "trigger", "create", "route_id", route.ID, "domains", route.Domains)
	return route, nil
}

// UpdateRoute replaces an existing route. If the resulting config would not load, nothing changes.
func (s *RouteService) UpdateRoute(ctx context.Context, id string, req CreateRouteRequest) (*domain.CaddyRoute, error) {
	return s.replaceRoute(ctx, "update", id, func(*domain.CaddyRoute) CreateRouteRequest { return req })
}

// PatchRoute changes only the fields present in req, merging with the stored route.
func (s *RouteService) PatchRoute(ctx context.Context, id string, req PatchRouteRequest) (*domain.CaddyRoute, error) {
	return s.replaceRoute(ctx, "patch", id, func(existing *domain.CaddyRoute) CreateRouteRequest {
		return mergePatch(existing, req)
	})
}

// replaceRoute reads the stored route and writes its replacement in the same transaction,
// so concurrent updates cannot overwrite each other with stale data.
func (s *RouteService) replaceRoute(ctx context.Context, trigger, id string, next func(existing *domain.CaddyRoute) CreateRouteRequest) (*domain.CaddyRoute, error) {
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
		return s.repo.SaveRoute(ctx, updated)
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
func (s *RouteService) GetRoute(ctx context.Context, id string) (*domain.CaddyRoute, error) {
	return s.repo.GetRouteByID(ctx, id)
}

// ListRoutes returns all active configured routes.
func (s *RouteService) ListRoutes(ctx context.Context) ([]domain.CaddyRoute, error) {
	return s.repo.ListActiveRoutes(ctx)
}

// DeleteRoute removes a route and publishes the new config revision.
func (s *RouteService) DeleteRoute(ctx context.Context, id string) error {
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
func (s *RouteService) ListRevisions(ctx context.Context, limit int) ([]domain.ConfigRevision, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	return s.repo.ListRevisions(ctx, limit)
}

// PreviewCaddyConfig returns the config pods should be running: the newest published revision.
func (s *RouteService) PreviewCaddyConfig(ctx context.Context) ([]byte, error) {
	rev, err := s.LatestRevision(ctx, 0)
	if err != nil {
		return nil, err
	}
	if rev == nil {
		return nil, fmt.Errorf("%w: no config has been published yet", domain.ErrNotFound)
	}
	return []byte(rev.CompiledJSON), nil
}

// Init loads the newest published revision at startup. If none exists, or the stored routes
// now compile differently (for example after a controller upgrade), it publishes a fresh one.
// It holds the change lock, so instances starting together publish at most one fresh revision.
func (s *RouteService) Init(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, applyTimeout)
	defer cancel()

	s.mu.Lock()
	defer s.mu.Unlock()

	var rev *domain.ConfigRevision
	reused := false
	err := s.repo.WithTx(ctx, func(txCtx context.Context) error {
		if err := s.repo.LockChanges(txCtx); err != nil {
			return err
		}
		latest, err := s.repo.LatestRevision(txCtx)
		if err != nil && !errors.Is(err, domain.ErrNotFound) {
			return err
		}
		routes, err := s.repo.ListActiveRoutes(txCtx)
		if err != nil {
			return err
		}
		if latest != nil {
			// Serve the stored revision right away, even if publishing a fresh one fails below.
			s.storeIfNewer(latest)

			recompiled, err := s.compiler.CompileJSON(routes, latest.RevisionNumber)
			if err != nil {
				return err
			}
			if sameJSON(recompiled, []byte(latest.CompiledJSON)) {
				rev, reused = latest, true
				return nil
			}
		}
		rev, err = s.publish(txCtx, "startup", routes)
		return err
	})
	if err != nil {
		return err
	}

	s.storeIfNewer(rev)
	s.checkedAt.Store(time.Now().UnixNano())
	if reused {
		slog.Info("Serving published config", "revision", rev.RevisionNumber)
	} else {
		slog.Info("Published config", "trigger", "startup", "revision", rev.RevisionNumber)
	}
	return nil
}

// CurrentRevision returns the newest revision this instance has in memory, or nil before the
// first one. Use LatestRevision where revisions published by other instances matter.
func (s *RouteService) CurrentRevision() *domain.ConfigRevision {
	return s.current.Load()
}

// LatestRevision returns the newest published revision, including ones other controller
// instances published. It asks the database at most once per revisionCheckInterval, or at once
// when atLeast is newer than what this instance has (a pod is already running it). If the
// database cannot be reached it keeps serving the revision in memory.
func (s *RouteService) LatestRevision(ctx context.Context, atLeast int64) (*domain.ConfigRevision, error) {
	if rev, ok := s.cachedRevision(atLeast); ok {
		return rev, nil
	}
	s.refreshMu.Lock()
	defer s.refreshMu.Unlock()
	if rev, ok := s.cachedRevision(atLeast); ok {
		return rev, nil // another request refreshed while this one waited
	}

	ctx, cancel := context.WithTimeout(ctx, revisionCheckTimeout)
	defer cancel()

	cur := s.current.Load()
	number, err := s.repo.LatestRevisionNumber(ctx)
	if err == nil && number > 0 && (cur == nil || number > cur.RevisionNumber) {
		var rev *domain.ConfigRevision
		if rev, err = s.repo.LatestRevision(ctx); err == nil {
			s.storeIfNewer(rev)
		}
	}
	s.checkedAt.Store(time.Now().UnixNano()) // also after a failure, so a database outage is not retried on every request
	if err != nil {
		if cur == nil {
			return nil, err
		}
		slog.Warn("Could not check for a newer config revision; serving the one in memory", "revision", cur.RevisionNumber, "error", err)
	}
	return s.current.Load(), nil
}

// cachedRevision returns the in-memory revision and whether it can be served without asking the database.
func (s *RouteService) cachedRevision(atLeast int64) (*domain.ConfigRevision, bool) {
	cur := s.current.Load()
	if time.Since(time.Unix(0, s.checkedAt.Load())) >= revisionCheckInterval {
		return cur, false
	}
	return cur, atLeast == 0 || (cur != nil && cur.RevisionNumber >= atLeast)
}

// storeIfNewer makes rev the current revision unless this instance already has a newer one.
func (s *RouteService) storeIfNewer(rev *domain.ConfigRevision) {
	for {
		cur := s.current.Load()
		if cur != nil && cur.RevisionNumber >= rev.RevisionNumber {
			return
		}
		if s.current.CompareAndSwap(cur, rev) {
			return
		}
	}
}

// apply runs mutate, compiles the resulting state, validates it and saves it as a new
// revision, all in one database transaction. Pods only ever see committed, valid revisions.
// routeID names the route being written, for the duplicate-host check ("" for deletes).
func (s *RouteService) apply(ctx context.Context, trigger, routeID string, mutate func(ctx context.Context) error) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), applyTimeout)
	defer cancel()

	s.mu.Lock()
	defer s.mu.Unlock()

	var published *domain.ConfigRevision
	err := s.repo.WithTx(ctx, func(txCtx context.Context) error {
		// Wait for changes on other instances first, so everything below sees their results.
		if err := s.repo.LockChanges(txCtx); err != nil {
			return err
		}
		if err := mutate(txCtx); err != nil {
			return err
		}

		routes, err := s.repo.ListActiveRoutes(txCtx)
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

	s.storeIfNewer(published)
	return nil
}

// publish compiles routes into the next revision, validates it and saves it inside txCtx.
func (s *RouteService) publish(txCtx context.Context, trigger string, routes []domain.CaddyRoute) (*domain.ConfigRevision, error) {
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
