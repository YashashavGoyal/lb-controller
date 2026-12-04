package routes

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sirupsen/logrus"

	"github.com/lb/control-plane/src/modules/targetgroups"
	"github.com/lb/control-plane/src/modules/wafpolicies"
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

// Triggers recorded on revisions that no route change caused.
const (
	TriggerStartup     = "startup"
	TriggerLBCreate    = "lb-create"
	TriggerTargetGroup = "target-group" // a target group the load balancer uses changed
	TriggerWAFPolicy   = "waf-policy"   // a WAF policy the load balancer uses changed
)

// ServedPorts are the ports the load balancer VM exposes for now (roadmap H3). A route saved
// earlier with another port keeps it, but no route may add one.
var ServedPorts = []string{":80", HTTPSPort}

// Service owns the route lifecycle: every change is validated, compiled into a new
// config revision and published atomically with the data it was compiled from.
// Each load balancer has its own routes and its own revisions; a change to one never
// touches another. Errors it returns for the client are *apperror.AppError.
type Service struct {
	repo      Store
	compiler  ConfigCompiler
	validator ConfigValidator

	statesMu sync.Mutex
	states   map[string]*lbState // by load balancer ID
}

// lbState is what this instance holds in memory for one load balancer.
type lbState struct {
	// mu serializes changes within this instance. Across instances, every change also takes the
	// database change lock for the load balancer (repo.LockChanges), so each revision is
	// compiled from the latest state.
	mu sync.Mutex

	// current is the newest published revision this instance knows of, served to pods from memory.
	// It only ever moves forward; LatestRevision refreshes it from the database.
	current   atomic.Pointer[ConfigRevision]
	checkedAt atomic.Int64 // unix nanos of the last database check for a newer revision
	refreshMu sync.Mutex   // one database check at a time
}

func NewService(repo Store, compiler ConfigCompiler, validator ConfigValidator) *Service {
	return &Service{
		repo:      repo,
		compiler:  compiler,
		validator: validator,
		states:    map[string]*lbState{},
	}
}

// state returns the in-memory state of lbID, creating it if needed.
func (s *Service) state(lbID string) *lbState {
	s.statesMu.Lock()
	defer s.statesMu.Unlock()
	st, ok := s.states[lbID]
	if !ok {
		st = &lbState{}
		s.states[lbID] = st
	}
	return st
}

// lookup returns the in-memory state of lbID, or nil if this instance has none.
func (s *Service) lookup(lbID string) *lbState {
	s.statesMu.Lock()
	defer s.statesMu.Unlock()
	return s.states[lbID]
}

// Forget drops what this instance holds in memory for a deleted load balancer.
func (s *Service) Forget(lbID string) {
	s.statesMu.Lock()
	defer s.statesMu.Unlock()
	delete(s.states, lbID)
}

// CreateRoute validates and saves a route on load balancer lbID and publishes its new config
// revision. Nothing is saved if the resulting config would not load in Caddy.
func (s *Service) CreateRoute(ctx context.Context, lbID string, req CreateRouteRequest) (*CaddyRoute, error) {
	route, err := buildRoute(lbID, generateID("route"), req, nil)
	if err != nil {
		return nil, err
	}

	route.Warnings, err = s.apply(ctx, lbID, "create", route.ID, func(ctx context.Context) error {
		return s.repo.SaveRoute(ctx, route)
	})
	if err != nil {
		return nil, err
	}

	logrus.WithFields(logrus.Fields{"trigger": "create", "lb_id": lbID, "route_id": route.ID, "domains": route.Domains}).Info("Published config")
	return route, nil
}

// UpdateRoute replaces an existing route. If the resulting config would not load, nothing changes.
func (s *Service) UpdateRoute(ctx context.Context, lbID, id string, req CreateRouteRequest) (*CaddyRoute, error) {
	return s.replaceRoute(ctx, lbID, "update", id, func(*CaddyRoute) CreateRouteRequest { return req })
}

// PatchRoute changes only the fields present in req, merging with the stored route.
func (s *Service) PatchRoute(ctx context.Context, lbID, id string, req PatchRouteRequest) (*CaddyRoute, error) {
	return s.replaceRoute(ctx, lbID, "patch", id, func(existing *CaddyRoute) CreateRouteRequest {
		return mergePatch(existing, req)
	})
}

// replaceRoute reads the stored route and writes its replacement in the same transaction,
// so concurrent updates cannot overwrite each other with stale data.
func (s *Service) replaceRoute(ctx context.Context, lbID, trigger, id string, next func(existing *CaddyRoute) CreateRouteRequest) (*CaddyRoute, error) {
	var updated *CaddyRoute
	warnings, err := s.apply(ctx, lbID, trigger, id, func(ctx context.Context) error {
		existing, err := s.repo.GetRouteByID(ctx, lbID, id)
		if err != nil {
			return err
		}
		updated, err = buildRoute(lbID, id, next(existing), existing)
		if err != nil {
			return err
		}
		return s.repo.SaveRoute(ctx, updated)
	})
	if err != nil {
		return nil, err
	}
	updated.Warnings = warnings

	logrus.WithFields(logrus.Fields{"trigger": trigger, "lb_id": lbID, "route_id": id, "domains": updated.Domains}).Info("Published config")
	return updated, nil
}

func mergePatch(existing *CaddyRoute, req PatchRouteRequest) CreateRouteRequest {
	merged := CreateRouteRequest{
		Name:          existing.Name,
		Domains:       existing.Domains,
		ListenPorts:   existing.ListenPorts,
		DefaultAction: existing.DefaultAction,
		Rules:         existing.Rules,
		WAFPolicyID:   existing.WAFPolicyID,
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
	if req.DefaultAction != nil {
		merged.DefaultAction = *req.DefaultAction
	}
	if req.Rules != nil {
		merged.Rules = *req.Rules
	}
	if req.WAFPolicyID != nil {
		merged.WAFPolicyID = *req.WAFPolicyID
	}
	return merged
}

// GetRoute returns a single route of load balancer lbID.
// Its warnings are recomputed, so they show for as long as the problem lasts.
func (s *Service) GetRoute(ctx context.Context, lbID, id string) (*CaddyRoute, error) {
	route, err := s.repo.GetRouteByID(ctx, lbID, id)
	if err != nil {
		return nil, err
	}
	if all, err := s.repo.ListActiveRoutes(ctx, lbID); err == nil {
		route.Warnings = shadowWarnings(all, id)
	}
	route.Warnings = append(route.Warnings, ruleShadowWarnings(route.Rules)...)
	return route, nil
}

// ListRoutes returns the active routes of load balancer lbID.
func (s *Service) ListRoutes(ctx context.Context, lbID string) ([]CaddyRoute, error) {
	return s.repo.ListActiveRoutes(ctx, lbID)
}

// DeleteRoute removes a route and publishes the new config revision.
func (s *Service) DeleteRoute(ctx context.Context, lbID, id string) error {
	_, err := s.apply(ctx, lbID, "delete", "", func(ctx context.Context) error {
		return s.repo.DeleteRoute(ctx, lbID, id)
	})
	if err != nil {
		return err
	}
	logrus.WithFields(logrus.Fields{"trigger": "delete", "lb_id": lbID, "route_id": id}).Info("Published config")
	return nil
}

// ListRevisions returns recent published revisions of load balancer lbID, newest first.
func (s *Service) ListRevisions(ctx context.Context, lbID string, limit int) ([]ConfigRevision, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	return s.repo.ListRevisions(ctx, lbID, limit)
}

// PreviewCaddyConfig returns the config the load balancer's pods should be running: its
// newest published revision.
func (s *Service) PreviewCaddyConfig(ctx context.Context, lbID string) ([]byte, error) {
	rev, err := s.LatestRevision(ctx, lbID, 0)
	if err != nil {
		return nil, err
	}
	if rev == nil {
		return nil, ErrNoConfigPublished
	}
	return []byte(rev.CompiledJSON), nil
}

// Init loads the newest published revision of every load balancer at startup. A load balancer
// without one, or whose stored routes now compile differently (for example after a controller
// upgrade), gets a fresh one. A failure on one load balancer does not stop the others.
func (s *Service) Init(ctx context.Context) error {
	ids, err := s.repo.ListLBIDs(ctx)
	if err != nil {
		return err
	}
	var errs []error
	for _, id := range ids {
		if err := s.initLB(ctx, id, TriggerStartup); err != nil {
			errs = append(errs, fmt.Errorf("load balancer %s: %w", id, err))
		}
	}
	return errors.Join(errs...)
}

// PublishInitial publishes the first config of a new load balancer, so its pods have
// something to fetch before any route exists.
func (s *Service) PublishInitial(ctx context.Context, lbID string) error {
	return s.initLB(ctx, lbID, TriggerLBCreate)
}

// initLB serves the stored revision of lbID, publishing a fresh one if there is none or the
// routes now compile differently. It holds the change lock, so instances starting together
// publish at most one fresh revision.
func (s *Service) initLB(ctx context.Context, lbID, trigger string) error {
	ctx, cancel := context.WithTimeout(ctx, applyTimeout)
	defer cancel()

	st := s.state(lbID)
	st.mu.Lock()
	defer st.mu.Unlock()

	var rev *ConfigRevision
	reused := false
	err := s.repo.WithTx(ctx, func(txCtx context.Context) error {
		if err := s.repo.LockChanges(txCtx, lbID); err != nil {
			return err
		}
		latest, err := s.repo.LatestRevision(txCtx, lbID)
		if err != nil && !errors.Is(err, ErrNoRevision) {
			return err
		}
		routes, err := s.listLocked(txCtx, lbID, "")
		if err != nil {
			return err
		}
		if latest != nil {
			// Serve the stored revision right away, even if publishing a fresh one fails below.
			st.storeIfNewer(latest)

			recompiled, err := s.compiler.CompileJSON(lbID, routes, latest.RevisionNumber)
			if err != nil {
				return err
			}
			if sameJSON(recompiled, []byte(latest.CompiledJSON)) {
				rev, reused = latest, true
				return nil
			}
		}
		rev, err = s.publish(txCtx, lbID, trigger, routes)
		return err
	})
	if err != nil {
		return err
	}

	st.storeIfNewer(rev)
	st.checkedAt.Store(time.Now().UnixNano())
	if reused {
		logrus.WithFields(logrus.Fields{"lb_id": lbID, "revision": rev.RevisionNumber}).Info("Serving published config")
	} else {
		logrus.WithFields(logrus.Fields{"trigger": trigger, "lb_id": lbID, "revision": rev.RevisionNumber}).Info("Published config")
	}
	return nil
}

// CurrentRevision returns the newest revision of lbID this instance has in memory, or nil
// before the first. Use LatestRevision where revisions published by other instances matter.
func (s *Service) CurrentRevision(lbID string) *ConfigRevision {
	if st := s.lookup(lbID); st != nil {
		return st.current.Load()
	}
	return nil
}

// NewestRevisionNumber returns the highest revision number this instance holds in memory
// across all load balancers, or 0 before the first.
func (s *Service) NewestRevisionNumber() int64 {
	s.statesMu.Lock()
	defer s.statesMu.Unlock()
	var n int64
	for _, st := range s.states {
		if rev := st.current.Load(); rev != nil && rev.RevisionNumber > n {
			n = rev.RevisionNumber
		}
	}
	return n
}

// LatestRevision returns the newest published revision of lbID, including ones other
// controller instances published. It asks the database at most once per revisionCheckInterval,
// or at once when atLeast is newer than what this instance has (a pod is already running it).
// If the database cannot be reached it keeps serving the revision in memory. It returns nil
// when lbID has no published revision (or does not exist).
func (s *Service) LatestRevision(ctx context.Context, lbID string, atLeast int64) (*ConfigRevision, error) {
	st := s.lookup(lbID)
	known := st != nil
	if !known {
		// Keep nothing in memory until the database confirms a revision exists, so requests
		// for unknown load balancers cannot grow the map.
		st = &lbState{}
	}
	if rev, ok := st.cachedRevision(atLeast); ok {
		return rev, nil
	}
	st.refreshMu.Lock()
	defer st.refreshMu.Unlock()
	if rev, ok := st.cachedRevision(atLeast); ok {
		return rev, nil // another request refreshed while this one waited
	}

	ctx, cancel := context.WithTimeout(ctx, revisionCheckTimeout)
	defer cancel()

	cur := st.current.Load()
	number, err := s.repo.LatestRevisionNumber(ctx, lbID)
	if err == nil && number == 0 {
		// The load balancer has no revision in the database: it was deleted (maybe by another
		// instance) or never existed. Drop what this instance holds, so its old config is not
		// served and the map does not keep it.
		if known {
			s.Forget(lbID)
		}
		return nil, nil
	}
	if err == nil && (cur == nil || number > cur.RevisionNumber) {
		var rev *ConfigRevision
		if rev, err = s.repo.LatestRevision(ctx, lbID); err == nil {
			if !known {
				st = s.state(lbID)
			}
			st.storeIfNewer(rev)
		}
	}
	st.checkedAt.Store(time.Now().UnixNano()) // also after a failure, so a database outage is not retried on every request
	if err != nil {
		if cur == nil {
			return nil, err
		}
		logrus.WithFields(logrus.Fields{"lb_id": lbID, "revision": cur.RevisionNumber}).WithError(err).Warn("Could not check for a newer config revision; serving the one in memory")
	}
	return st.current.Load(), nil
}

// cachedRevision returns the in-memory revision and whether it can be served without asking the database.
func (st *lbState) cachedRevision(atLeast int64) (*ConfigRevision, bool) {
	cur := st.current.Load()
	if time.Since(time.Unix(0, st.checkedAt.Load())) >= revisionCheckInterval {
		return cur, false
	}
	return cur, atLeast == 0 || (cur != nil && cur.RevisionNumber >= atLeast)
}

// storeIfNewer makes rev the current revision unless this instance already has a newer one.
func (st *lbState) storeIfNewer(rev *ConfigRevision) {
	for {
		cur := st.current.Load()
		if cur != nil && cur.RevisionNumber >= rev.RevisionNumber {
			return
		}
		if st.current.CompareAndSwap(cur, rev) {
			return
		}
	}
}

// apply runs mutate, compiles the load balancer's resulting state, validates it and saves it
// as a new revision, all in one database transaction. Pods only ever see committed, valid
// revisions. routeID names the route being written, for the duplicate-host check and the
// warnings it returns ("" for deletes).
func (s *Service) apply(ctx context.Context, lbID, trigger, routeID string, mutate func(ctx context.Context) error) ([]string, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), applyTimeout)
	defer cancel()

	st := s.state(lbID)
	st.mu.Lock()
	defer st.mu.Unlock()

	var published *ConfigRevision
	var warnings []string
	err := s.repo.WithTx(ctx, func(txCtx context.Context) error {
		// Wait for changes on other instances first, so everything below sees their results.
		if err := s.repo.LockChanges(txCtx, lbID); err != nil {
			return err
		}
		if err := mutate(txCtx); err != nil {
			return err
		}

		routes, err := s.listLocked(txCtx, lbID, "")
		if err != nil {
			return err
		}
		if err := checkHostConflicts(routes, routeID); err != nil {
			return err
		}
		warnings = shadowWarnings(routes, routeID)
		if i := slices.IndexFunc(routes, func(r CaddyRoute) bool { return r.ID == routeID }); i >= 0 {
			warnings = append(warnings, ruleShadowWarnings(routes[i].Rules)...)
		}
		published, err = s.publish(txCtx, lbID, trigger, routes)
		return err
	})
	if err != nil {
		return nil, err
	}

	st.storeIfNewer(published)
	return warnings, nil
}

// listLocked takes the shared lock of every target group and WAF policy lbID's routes use
// (except heldKey, the lock the caller holds exclusively), then returns the routes with those
// loaded. A change to one of them waits until this transaction ends, so no config is compiled
// from a group or policy that is changing. Every forward action must reach a group, and every
// WAF policy must be one, of the load balancer's project.
func (s *Service) listLocked(txCtx context.Context, lbID, heldKey string) ([]CaddyRoute, error) {
	tgIDs, err := s.repo.TargetGroupIDsOfLB(txCtx, lbID)
	if err != nil {
		return nil, err
	}
	wafIDs, err := s.repo.WAFPolicyIDsOfLB(txCtx, lbID)
	if err != nil {
		return nil, err
	}
	keys := make([]string, 0, len(tgIDs)+len(wafIDs))
	for _, id := range tgIDs {
		keys = append(keys, targetgroups.LockKey(id))
	}
	for _, id := range wafIDs {
		keys = append(keys, wafpolicies.LockKey(id))
	}
	sort.Strings(keys)
	for _, key := range keys {
		if key == heldKey {
			continue
		}
		if err := s.repo.LockShared(txCtx, key); err != nil {
			return nil, err
		}
	}
	routes, err := s.repo.ListActiveRoutes(txCtx, lbID)
	if err != nil {
		return nil, err
	}
	for _, r := range routes {
		if r.WAFPolicyID != "" && r.WAFPolicy == nil {
			return nil, errInvalidRoute(fmt.Errorf("WAF policy %s not found in this load balancer's project", r.WAFPolicyID))
		}
		actions := []Action{r.DefaultAction}
		for _, rule := range r.Rules {
			actions = append(actions, rule.Action)
		}
		for _, a := range actions {
			if a.Type == ActionForward && a.TargetGroup == nil {
				return nil, errInvalidRoute(fmt.Errorf("target group %s not found in this load balancer's project", a.TargetGroupID))
			}
		}
	}
	return routes, nil
}

// sharedResource is a resource the routes of many load balancers can use (a target group or a
// WAF policy): changing it publishes a new config to each of them.
type sharedResource struct {
	kind     string // for messages: "target group", "WAF policy"
	id       string
	lockKey  string
	trigger  string
	lbsUsing func(ctx context.Context, id string) ([]string, error)
}

// ApplyTargetGroup runs change (a change to target group id) and publishes a new config to
// every load balancer that uses the group, all in one transaction: if any config is rejected,
// nothing changes. It implements targetgroups.Publisher.
func (s *Service) ApplyTargetGroup(ctx context.Context, id string, change func(ctx context.Context) error) error {
	return s.applyShared(ctx, sharedResource{kind: "target group", id: id, lockKey: targetgroups.LockKey(id),
		trigger: TriggerTargetGroup, lbsUsing: s.repo.LBsUsingTargetGroup}, change)
}

// ApplyWAFPolicy is ApplyTargetGroup for WAF policy id. It implements wafpolicies.Publisher.
func (s *Service) ApplyWAFPolicy(ctx context.Context, id string, change func(ctx context.Context) error) error {
	return s.applyShared(ctx, sharedResource{kind: "WAF policy", id: id, lockKey: wafpolicies.LockKey(id),
		trigger: TriggerWAFPolicy, lbsUsing: s.repo.LBsUsingWAFPolicy}, change)
}

func (s *Service) applyShared(ctx context.Context, res sharedResource, change func(ctx context.Context) error) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), applyTimeout)
	defer cancel()

	// Load balancers are locked before the resource (the order route changes use too), so the
	// set is read first; if a route started using it meanwhile, try again with the new set.
	for attempt := 1; ; attempt++ {
		lbIDs, err := res.lbsUsing(ctx, res.id)
		if err != nil {
			return err
		}
		retry, err := s.applySharedOnce(ctx, res, lbIDs, change)
		if !retry {
			return err
		}
		if attempt == 5 {
			return errHostConflict(fmt.Sprintf("the routes using this %s kept changing; try again", res.kind))
		}
	}
}

func (s *Service) applySharedOnce(ctx context.Context, res sharedResource, lbIDs []string, change func(ctx context.Context) error) (retry bool, err error) {
	sort.Strings(lbIDs)
	for _, lbID := range lbIDs {
		st := s.state(lbID)
		st.mu.Lock()
		defer st.mu.Unlock()
	}

	published := map[string]*ConfigRevision{}
	err = s.repo.WithTx(ctx, func(txCtx context.Context) error {
		for _, lbID := range lbIDs {
			if err := s.repo.LockChanges(txCtx, lbID); err != nil {
				return err
			}
		}
		if err := s.repo.LockChanges(txCtx, res.lockKey); err != nil {
			return err
		}
		now, err := res.lbsUsing(txCtx, res.id)
		if err != nil {
			return err
		}
		for _, lbID := range now {
			if !slices.Contains(lbIDs, lbID) {
				retry = true
				return errRetry
			}
		}
		if err := change(txCtx); err != nil {
			return err
		}
		for _, lbID := range now {
			routes, err := s.listLocked(txCtx, lbID, res.lockKey)
			if err != nil {
				return err
			}
			if published[lbID], err = s.publish(txCtx, lbID, res.trigger, routes); err != nil {
				return fmt.Errorf("load balancer %s: %w", lbID, err)
			}
		}
		return nil
	})
	if retry {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	for lbID, rev := range published {
		s.state(lbID).storeIfNewer(rev)
		logrus.WithFields(logrus.Fields{"trigger": res.trigger, "lb_id": lbID, "resource_id": res.id, "revision": rev.RevisionNumber}).Info("Published config")
	}
	return false, nil
}

var errRetry = errors.New("retry")

// publish compiles routes into the next revision of lbID, validates it and saves it inside txCtx.
func (s *Service) publish(txCtx context.Context, lbID, trigger string, routes []CaddyRoute) (*ConfigRevision, error) {
	number, err := s.repo.NextRevisionNumber(txCtx, lbID)
	if err != nil {
		return nil, err
	}
	compiled, err := s.compiler.CompileJSON(lbID, routes, number)
	if err != nil {
		return nil, fmt.Errorf("compilation failed: %w", err)
	}
	if err := s.validator.Validate(compiled); err != nil {
		logrus.WithFields(logrus.Fields{"trigger": trigger, "lb_id": lbID}).WithError(err).Warn("Config failed validation, not publishing")
		return nil, errConfigRejected(err)
	}

	rev := &ConfigRevision{
		ID:             generateID("rev"),
		LBID:           lbID,
		RevisionNumber: number,
		Trigger:        trigger,
		CompiledJSON:   string(compiled),
		CaddyStatus:    RevisionPublished,
		AppliedAt:      time.Now().UTC(),
	}
	if err := s.repo.SaveRevision(txCtx, rev); err != nil {
		return nil, err
	}
	return rev, nil
}

// buildRoute turns a request into a normalized, validated route. existing is nil on create.
func buildRoute(lbID, id string, req CreateRouteRequest, existing *CaddyRoute) (*CaddyRoute, error) {
	now := time.Now().UTC()
	route := &CaddyRoute{
		ID:            id,
		LBID:          lbID,
		Name:          req.Name,
		Domains:       req.Domains,
		ListenPorts:   req.ListenPorts,
		IsActive:      true,
		DefaultAction: req.DefaultAction,
		Rules:         append([]Rule(nil), req.Rules...),
		WAFPolicyID:   req.WAFPolicyID,
		CreatedAt:     now,
		UpdatedAt:     now,
	}

	if existing != nil {
		route.IsActive = existing.IsActive
		route.CreatedAt = existing.CreatedAt
	}

	route.Normalize()
	for i := range route.Rules {
		route.Rules[i].ID = generateID("rule")
	}

	if err := route.Validate(); err != nil {
		return nil, errInvalidRoute(err)
	}
	for _, p := range route.ListenPorts {
		if !slices.Contains(ServedPorts, p) && (existing == nil || !slices.Contains(existing.ListenPorts, p)) {
			return nil, errInvalidRoute(fmt.Errorf("listen port %s is not served yet: use :80 and/or :443", p))
		}
	}
	return route, nil
}

// shadowWarnings says when a domain of route routeID never gets traffic on a port because a
// wildcard of another route, earlier in match order (created earlier), takes it first, or the
// other way round (roadmap H5). The order stays as created; this only warns.
func shadowWarnings(routes []CaddyRoute, routeID string) []string {
	if routeID == "" {
		return nil
	}
	idx := slices.IndexFunc(routes, func(r CaddyRoute) bool { return r.ID == routeID })
	if idx < 0 {
		return nil
	}
	me := routes[idx]
	var out []string
	for i, other := range routes {
		if i == idx {
			continue
		}
		first, second := other, me // first is matched before second
		if i > idx {
			first, second = me, other
		}
		for _, port := range me.ListenPorts {
			if !slices.Contains(other.ListenPorts, port) {
				continue
			}
			for _, w := range first.Domains {
				for _, h := range second.Domains {
					if coveredBy(h, w) {
						out = append(out, fmt.Sprintf("%s on %s goes to route %q (%s, created earlier), never to route %q (%s)", h, port, first.Name, w, second.Name, h))
					}
				}
			}
		}
	}
	return out
}

// ruleShadowWarnings says when a path of a rule never reaches it because an earlier rule (lower
// priority number) that matches on path only has a X/* pattern taking everything that path can
// match. The rules stay as given; this only warns.
func ruleShadowWarnings(rules []Rule) []string {
	sorted := slices.Clone(rules)
	slices.SortStableFunc(sorted, func(a, b Rule) int { return a.Priority - b.Priority })
	var out []string
	for j, later := range sorted {
		for _, p := range pathValues(later) {
			for _, earlier := range sorted[:j] {
				if len(earlier.Conditions) != 1 {
					continue // other conditions may not hold, so the earlier rule may let it through
				}
				if w := coveringPrefix(p, pathValues(earlier)); w != "" {
					out = append(out, fmt.Sprintf("rule %d never gets path %s: rule %d comes first and its %s also takes %s", later.Priority, p, earlier.Priority, w, p))
					break
				}
			}
		}
	}
	return out
}

func pathValues(r Rule) []string {
	for _, c := range r.Conditions {
		if c.Type == ConditionPath {
			return c.Values
		}
	}
	return nil
}

// coveringPrefix returns the X/* pattern among patterns that takes everything path (exact or
// with *) can match, or "". Everything a pattern matches starts with its text before the first
// *, so X/* covers it when that text starts with X/; it also covers X itself when X/* is
// expanded to match X (see PrefixBase). Matching is case-insensitive, like Caddy's.
func coveringPrefix(path string, patterns []string) string {
	p := strings.ToLower(path)
	fixed, _, wild := strings.Cut(p, "*")
	for _, w := range patterns {
		lw := strings.ToLower(w)
		base, ok := strings.CutSuffix(lw, "/*")
		if !ok || strings.Contains(base, "*") {
			continue
		}
		if strings.HasPrefix(fixed, base+"/") {
			return w
		}
		if exp, ok := PrefixBase(lw); ok && !wild && p == exp {
			return w
		}
	}
	return ""
}

// checkHostConflicts fails if routeID claims a host and port that another active route already serves.
func checkHostConflicts(routes []CaddyRoute, routeID string) error {
	if routeID == "" {
		return nil
	}
	owner := make(map[string]CaddyRoute)
	for _, r := range routes {
		for _, key := range r.HostKeys() {
			prev, taken := owner[key]
			if taken && (prev.ID == routeID || r.ID == routeID) {
				other := prev
				if prev.ID == routeID {
					other = r
				}
				return errHostConflict(fmt.Sprintf("%s is already served by route %q (%s)", key, other.Name, other.ID))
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
