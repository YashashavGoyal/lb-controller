package wafpolicies

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/lb/control-plane/internal/apperror"
	"github.com/lb/control-plane/internal/tenant"
)

// Store is the persistence the service needs. Repository implements it.
type Store interface {
	WithTx(ctx context.Context, fn func(ctx context.Context) error) error
	LockChanges(ctx context.Context, key string) error
	List(ctx context.Context, scope tenant.Scope) ([]Policy, error)
	Get(ctx context.Context, scope tenant.Scope, id string) (*Policy, error)
	Insert(ctx context.Context, p *Policy) error
	Update(ctx context.Context, p *Policy) error
	Delete(ctx context.Context, scope tenant.Scope, id string) error
}

// Publisher publishes the configs of the load balancers that use a policy. The routes service
// implements it.
type Publisher interface {
	// ApplyWAFPolicy runs change in one transaction, with every load balancer that uses policy
	// id locked, then publishes a new config to each of them. If any config is rejected,
	// nothing changes: all or nothing.
	ApplyWAFPolicy(ctx context.Context, id string, change func(ctx context.Context) error) error
}

// Checker loads a policy's WAF the way a data-plane pod would, so a policy no route uses yet
// is still checked. internal/caddy.Validator implements it.
type Checker interface {
	CheckWAFPolicy(p *Policy) error
}

// LockKey is the change lock of a policy. Route changes hold it (shared) while they compile a
// config with the policy, so a policy change waits for them and they see its result.
func LockKey(id string) string { return "waf-policy/" + id }

// API errors.
var ErrNotFound = apperror.NotFound("WAF policy not found")

// Service manages the project's WAF policies. Errors it returns for the client are
// *apperror.AppError.
type Service struct {
	repo      Store
	checker   Checker
	publisher Publisher
}

func NewService(repo Store, checker Checker, publisher Publisher) *Service {
	return &Service{repo: repo, checker: checker, publisher: publisher}
}

func invalid(err error) *apperror.AppError {
	ae := apperror.Validation(err.Error())
	ae.Err = err
	return ae
}

func apiErr(err error, name string) error {
	switch {
	case errors.Is(err, errNotFound):
		return ErrNotFound
	case errors.Is(err, errNameTaken):
		return apperror.Conflict(fmt.Sprintf("a WAF policy named %q already exists in this project", name))
	}
	return err
}

// List returns the scope's policies, each with the routes using it.
func (s *Service) List(ctx context.Context, scope tenant.Scope) ([]Policy, error) {
	return s.repo.List(ctx, scope)
}

// Get returns one of the scope's policies.
func (s *Service) Get(ctx context.Context, scope tenant.Scope, id string) (*Policy, error) {
	p, err := s.repo.Get(ctx, scope, id)
	return p, apiErr(err, "")
}

// build turns a request into the settings of p, checking that its WAF loads.
func (s *Service) build(p *Policy, req Request) error {
	normalize(&req)
	if err := validate(&req); err != nil {
		return invalid(err)
	}
	p.Name, p.Description, p.Mode = req.Name, req.Description, req.Mode
	p.ManagedRules, p.IPLists, p.CustomDirectives = *req.ManagedRules, *req.IPLists, req.CustomDirectives
	p.Exclusions, p.CustomRules = req.Exclusions, req.CustomRules
	p.UpdatedAt = time.Now().UTC()
	if err := s.checker.CheckWAFPolicy(p); err != nil {
		return apperror.Validation("the WAF rules do not load: " + err.Error())
	}
	return nil
}

// Create makes a policy in the scope.
func (s *Service) Create(ctx context.Context, scope tenant.Scope, req Request) (*Policy, error) {
	p := &Policy{ID: newID("waf"), ProjectID: scope.ProjectID, RegionID: scope.RegionID}
	if err := s.build(p, req); err != nil {
		return nil, err
	}
	// Off pauses a policy routes already use; a new policy that does nothing has no purpose.
	if p.Mode == ModeOff {
		return nil, invalid(errors.New("mode off is for pausing an existing policy: create it in block or detect mode"))
	}
	p.CreatedAt = p.UpdatedAt
	if err := s.repo.Insert(ctx, p); err != nil {
		return nil, apiErr(err, p.Name)
	}
	return s.Get(ctx, scope, p.ID)
}

// Update replaces a policy's settings and publishes a new config to every load balancer that
// uses it, all or nothing.
func (s *Service) Update(ctx context.Context, scope tenant.Scope, id string, req Request) (*Policy, error) {
	p, err := s.Get(ctx, scope, id)
	if err != nil {
		return nil, err
	}
	if err := s.build(p, req); err != nil {
		return nil, err
	}
	err = s.publisher.ApplyWAFPolicy(ctx, id, func(ctx context.Context) error {
		return s.repo.Update(ctx, p)
	})
	if err != nil {
		return nil, apiErr(err, p.Name)
	}
	return s.Get(ctx, scope, id)
}

// Delete removes a policy no route uses. One in use is refused (409), naming the routes.
func (s *Service) Delete(ctx context.Context, scope tenant.Scope, id string) error {
	return s.repo.WithTx(ctx, func(ctx context.Context) error {
		if err := s.repo.LockChanges(ctx, LockKey(id)); err != nil {
			return err
		}
		p, err := s.repo.Get(ctx, scope, id)
		if err != nil {
			return apiErr(err, "")
		}
		if len(p.UsedBy) > 0 {
			return errInUseBy(p)
		}
		err = s.repo.Delete(ctx, scope, id)
		if errors.Is(err, errInUse) {
			return errInUseBy(p)
		}
		return apiErr(err, "")
	})
}

func errInUseBy(p *Policy) *apperror.AppError {
	names := make([]string, 0, len(p.UsedBy))
	for _, u := range p.UsedBy {
		names = append(names, u.LBName+" / "+u.RouteName)
	}
	if len(names) == 0 {
		names = append(names, "a route")
	}
	ae := apperror.Conflict(fmt.Sprintf("WAF policy %q is used by %s: change those routes first", p.Name, strings.Join(names, ", ")))
	ae.Details = map[string]any{"used_by": p.UsedBy}
	return ae
}

func newID(prefix string) string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return prefix + "-" + hex.EncodeToString(b)
}
