package targetgroups

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/lb/control-plane/internal/apperror"
	"github.com/lb/control-plane/internal/cloud"
	"github.com/lb/control-plane/internal/tenant"
)

// Store is the persistence the service needs. Repository implements it.
type Store interface {
	WithTx(ctx context.Context, fn func(ctx context.Context) error) error
	LockChanges(ctx context.Context, key string) error
	List(ctx context.Context, scope tenant.Scope) ([]TargetGroup, error)
	Get(ctx context.Context, scope tenant.Scope, id string) (*TargetGroup, error)
	Insert(ctx context.Context, g *TargetGroup) error
	Update(ctx context.Context, g *TargetGroup) error
	Delete(ctx context.Context, scope tenant.Scope, id string) error
}

// Publisher publishes the configs of the load balancers that use a target group. The routes
// service implements it.
type Publisher interface {
	// ApplyTargetGroup runs change in one transaction, with every load balancer that uses group
	// id locked, then publishes a new config to each of them. If any config is rejected, nothing
	// changes: all or nothing.
	ApplyTargetGroup(ctx context.Context, id string, change func(ctx context.Context) error) error
}

// LockKey is the change lock of a target group. Route changes hold it (shared) while they
// compile a config with the group, so a group change waits for them and they see its result.
func LockKey(id string) string { return "target-group/" + id }

// API errors.
var (
	ErrNotFound = apperror.NotFound("Target group not found")
)

// Service manages the project's target groups. Errors it returns for the client are
// *apperror.AppError.
type Service struct {
	repo      Store
	provider  cloud.Provider
	publisher Publisher
}

func NewService(repo Store, provider cloud.Provider, publisher Publisher) *Service {
	return &Service{repo: repo, provider: provider, publisher: publisher}
}

func invalid(err error) *apperror.AppError {
	ae := apperror.Validation(err.Error())
	ae.Err = err
	return ae
}

func (s *Service) mapErr(err error, name string) error {
	switch {
	case errors.Is(err, errNotFound):
		return ErrNotFound
	case errors.Is(err, errNameTaken):
		return apperror.Conflict(fmt.Sprintf("a target group named %q already exists in this project", name))
	}
	return err
}

// List returns the scope's target groups, each with its targets and the routes using it.
func (s *Service) List(ctx context.Context, scope tenant.Scope) ([]TargetGroup, error) {
	return s.repo.List(ctx, scope)
}

// Get returns one of the scope's target groups.
func (s *Service) Get(ctx context.Context, scope tenant.Scope, id string) (*TargetGroup, error) {
	g, err := s.repo.Get(ctx, scope, id)
	return g, s.mapErr(err, "")
}

// Servers lists the project's VMs on networkID that a target group can use.
func (s *Service) Servers(ctx context.Context, scope tenant.Scope, networkID string) ([]cloud.Server, error) {
	if !tenant.ValidID(networkID) {
		return nil, apperror.Validation("network_id is required")
	}
	if err := s.checkNetwork(ctx, scope, networkID); err != nil {
		return nil, err
	}
	list, err := s.provider.Servers(ctx, scope.ProjectID, scope.RegionID, networkID)
	if err != nil {
		return nil, cloud.AppError(err, "Could not list servers from OpenStack")
	}
	return list, nil
}

func (s *Service) checkNetwork(ctx context.Context, scope tenant.Scope, networkID string) error {
	if err := cloud.AppError(s.provider.CheckRegion(scope.RegionID), ""); err != nil {
		return err
	}
	return cloud.AppError(s.provider.CheckNetwork(ctx, scope.ProjectID, scope.RegionID, networkID), "Could not check the network in OpenStack")
}

// Create makes a target group in the scope. Picked VMs are resolved to their IPs on the network.
func (s *Service) Create(ctx context.Context, scope tenant.Scope, req Request) (*TargetGroup, error) {
	normalize(&req)
	if err := validate(req); err != nil {
		return nil, invalid(err)
	}
	if !tenant.ValidID(req.NetworkID) {
		return nil, apperror.Validation("network_id is not a valid ID")
	}
	if err := s.checkNetwork(ctx, scope, req.NetworkID); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	g := &TargetGroup{ID: newID("tg"), ProjectID: scope.ProjectID, RegionID: scope.RegionID, NetworkID: req.NetworkID, CreatedAt: now}
	if err := s.fill(ctx, g, req, now); err != nil {
		return nil, err
	}
	if err := s.repo.Insert(ctx, g); err != nil {
		return nil, s.mapErr(err, g.Name)
	}
	return s.Get(ctx, scope, g.ID)
}

// Update replaces a target group's settings and targets and publishes a new config to every
// load balancer that uses it, all or nothing. The network cannot change.
func (s *Service) Update(ctx context.Context, scope tenant.Scope, id string, req Request) (*TargetGroup, error) {
	g, err := s.Get(ctx, scope, id)
	if err != nil {
		return nil, err
	}
	normalize(&req)
	if req.NetworkID == "" {
		req.NetworkID = g.NetworkID
	}
	if req.NetworkID != g.NetworkID {
		return nil, apperror.Validation("network_id cannot change: make a new target group for another network")
	}
	if err := validate(req); err != nil {
		return nil, invalid(err)
	}
	if err := s.fill(ctx, g, req, time.Now().UTC()); err != nil {
		return nil, err
	}
	err = s.publisher.ApplyTargetGroup(ctx, id, func(ctx context.Context) error {
		return s.repo.Update(ctx, g)
	})
	if err != nil {
		return nil, s.mapErr(err, g.Name)
	}
	return s.Get(ctx, scope, id)
}

// Delete removes a target group no route uses. One in use is refused (409), naming the routes.
func (s *Service) Delete(ctx context.Context, scope tenant.Scope, id string) error {
	return s.repo.WithTx(ctx, func(ctx context.Context) error {
		if err := s.repo.LockChanges(ctx, LockKey(id)); err != nil {
			return err
		}
		g, err := s.repo.Get(ctx, scope, id)
		if err != nil {
			return s.mapErr(err, "")
		}
		if len(g.UsedBy) > 0 {
			return errInUseBy(g)
		}
		err = s.repo.Delete(ctx, scope, id)
		if errors.Is(err, errInUse) {
			return errInUseBy(g)
		}
		return s.mapErr(err, "")
	})
}

func errInUseBy(g *TargetGroup) *apperror.AppError {
	names := make([]string, 0, len(g.UsedBy))
	for _, u := range g.UsedBy {
		names = append(names, fmt.Sprintf("%s / %s (%s)", u.LBName, u.RouteName, u.Where))
	}
	if len(names) == 0 {
		names = append(names, "a route")
	}
	ae := apperror.Conflict(fmt.Sprintf("target group %q is used by %s: change those routes first", g.Name, strings.Join(names, ", ")))
	ae.Details = map[string]any{"used_by": g.UsedBy}
	return ae
}

// fill sets g's settings and targets from a normalized, validated request, resolving picked VMs
// to their IPs on g's network.
func (s *Service) fill(ctx context.Context, g *TargetGroup, req Request, now time.Time) error {
	targets := make([]Target, 0, len(req.Targets))
	var servers map[string]cloud.Server
	seen := map[string]bool{}
	for _, t := range req.Targets {
		ip := t.IP
		if t.ServerID != "" {
			if servers == nil {
				list, err := s.provider.Servers(ctx, g.ProjectID, g.RegionID, g.NetworkID)
				if err != nil {
					return cloud.AppError(err, "Could not list servers from OpenStack")
				}
				servers = make(map[string]cloud.Server, len(list))
				for _, v := range list {
					servers[v.ID] = v
				}
			}
			v, ok := servers[t.ServerID]
			if !ok {
				return apperror.Validation(fmt.Sprintf("server %s is not a VM of this project with an address on network %s", t.ServerID, g.NetworkID))
			}
			ip = v.IP
		}
		a, err := CheckTargetIP(ip)
		if err != nil {
			return invalid(err)
		}
		ip = a.String()
		if seen[ip] {
			return apperror.Validation(fmt.Sprintf("target %s is listed twice", ip))
		}
		seen[ip] = true
		targets = append(targets, Target{ID: newID("tgt"), ServerID: t.ServerID, IP: ip, Weight: t.Weight})
	}
	g.Name, g.Protocol, g.Port, g.Algorithm = req.Name, req.Protocol, req.Port, req.Algorithm
	g.HealthCheck, g.Targets, g.UpdatedAt = *req.HealthCheck, targets, now
	return nil
}

func newID(prefix string) string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return prefix + "-" + hex.EncodeToString(b)
}
