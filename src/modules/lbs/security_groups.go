package lbs

import (
	"context"
	"net/http"
	"slices"

	"github.com/go-chi/chi/v5"
	"github.com/sirupsen/logrus"

	"github.com/lb/control-plane/internal/apperror"
	"github.com/lb/control-plane/internal/cloud"
	"github.com/lb/control-plane/internal/http/response"
	"github.com/lb/control-plane/internal/tenant"
)

// Changing a load balancer's security groups, following docs/security-groups.md:
//   - the port in OpenStack is the truth; the database copy is refreshed from it (rule 8);
//   - one change per load balancer at a time, computed from the port's groups as they are
//     while the lock is held, so concurrent changes are never lost (rule 4);
//   - everything is checked before the port changes, and the port is put back if recording
//     the change fails (rules 1 and 2);
//   - attach, remove and replace state the end result, so repeating one changes nothing
//     (rule 6).

// SecurityGroupsView is a load balancer's groups as its port has them.
type SecurityGroupsView struct {
	SecurityGroupIDs []string `json:"security_group_ids"`
	// The group made for this load balancer; deleted with it unless kept.
	OwnSecurityGroupID string `json:"own_security_group_id,omitempty"`
	// "port": read from the VM's port in OpenStack. "record": the saved copy, because the
	// load balancer has no port yet (being created) or it could not be read.
	Source string `json:"source" enums:"port,record"`
	// Whether this call changed the port. False when it already had the asked-for groups.
	Changed bool `json:"changed"`
	// Set when the groups leave inbound TCP 80 or 443 closed.
	Warnings []string `json:"warnings,omitempty"`
}

// errLastGroup refuses to leave a port with no group: OpenStack then blocks all traffic.
var errLastGroup = apperror.Conflict("a load balancer needs at least one security group; with none, OpenStack blocks all its traffic in and out. Attach another one first")

func lockKey(id string) string { return "security-groups/" + id }

// SecurityGroups returns the load balancer's groups as its port has them, and refreshes the
// saved copy if it drifted (say, after a change in Horizon).
func (s *Service) SecurityGroups(ctx context.Context, scope tenant.Scope, id string) (*SecurityGroupsView, error) {
	lb, err := s.repo.Get(ctx, scope, id)
	if err != nil {
		return nil, err
	}
	view := &SecurityGroupsView{SecurityGroupIDs: nonNilIDs(lb.SecurityGroupIDs), OwnSecurityGroupID: lb.SecurityGroupID, Source: "record"}
	if lb.State != StateActive || lb.PortID == "" {
		return view, nil
	}
	onPort, err := s.provider.PortSecurityGroups(ctx, scope.ProjectID, scope.RegionID, lb.PortID)
	if err != nil {
		logrus.WithError(err).WithField("lb_id", id).Warn("Could not read the port's security groups; showing the saved copy")
		return view, nil
	}
	if !slices.Equal(onPort, lb.SecurityGroupIDs) {
		if err := s.repo.RefreshSecurityGroups(ctx, scope, id, onPort); err != nil {
			logrus.WithError(err).WithField("lb_id", id).Warn("Could not refresh the saved security groups")
		}
	}
	view.SecurityGroupIDs, view.Source = nonNilIDs(onPort), "port"
	return view, nil
}

// AttachSecurityGroup adds group sgID to the load balancer's port. Already attached: no change.
func (s *Service) AttachSecurityGroup(ctx context.Context, scope tenant.Scope, id, sgID string) (*SecurityGroupsView, error) {
	return s.changeGroups(ctx, scope, id, func(current []string) ([]string, error) {
		if slices.Contains(current, sgID) {
			return current, nil
		}
		return append(slices.Clone(current), sgID), nil
	})
}

// DetachSecurityGroup takes group sgID off the load balancer's port; the group is not deleted.
// Not attached: no change. The last group cannot be removed.
func (s *Service) DetachSecurityGroup(ctx context.Context, scope tenant.Scope, id, sgID string) (*SecurityGroupsView, error) {
	return s.changeGroups(ctx, scope, id, func(current []string) ([]string, error) {
		if !slices.Contains(current, sgID) {
			return current, nil
		}
		if len(current) == 1 {
			return nil, errLastGroup
		}
		return slices.DeleteFunc(slices.Clone(current), func(g string) bool { return g == sgID }), nil
	})
}

// SetSecurityGroups replaces the groups on the load balancer's port with req's. The same list
// again: no change. Detached groups, even the load balancer's own, are not deleted.
func (s *Service) SetSecurityGroups(ctx context.Context, scope tenant.Scope, id string, req SecurityGroupsRequest) (*SecurityGroupsView, error) {
	if len(req.SecurityGroupIDs) == 0 {
		return nil, errLastGroup
	}
	return s.changeGroups(ctx, scope, id, func([]string) ([]string, error) {
		return req.SecurityGroupIDs, nil
	})
}

// changeGroups runs one change to the port's groups: under the load balancer's lock, from the
// port's current groups, checked first, port put back if recording fails.
func (s *Service) changeGroups(ctx context.Context, scope tenant.Scope, id string, next func(current []string) ([]string, error)) (*SecurityGroupsView, error) {
	var (
		view     *SecurityGroupsView
		lb       *LoadBalancer
		before   []string
		portDone bool
	)
	err := s.repo.WithTx(ctx, func(ctx context.Context) error {
		if err := s.repo.LockChanges(ctx, lockKey(id)); err != nil {
			return err
		}
		var err error
		if lb, err = s.repo.Get(ctx, scope, id); err != nil {
			return err
		}
		if lb.State != StateActive || lb.PortID == "" {
			return apperror.Conflict("security groups can only be changed while the load balancer is ACTIVE")
		}
		// The truth, read while no other change can run.
		if before, err = s.provider.PortSecurityGroups(ctx, scope.ProjectID, scope.RegionID, lb.PortID); err != nil {
			return cloud.AppError(err, "Could not read the load balancer's security groups from OpenStack")
		}
		want, err := next(before)
		if err != nil {
			return err
		}
		if len(want) == 0 {
			return errLastGroup
		}
		// Check every group before changing anything; also drops duplicates and gives warnings.
		ids, warnings, err := s.groups.Resolve(ctx, scope, want)
		if err != nil {
			return err
		}
		view = &SecurityGroupsView{SecurityGroupIDs: ids, OwnSecurityGroupID: lb.SecurityGroupID, Source: "port", Warnings: warnings}
		if !slices.Equal(ids, before) {
			if err := s.provider.SetPortSecurityGroups(ctx, scope.ProjectID, scope.RegionID, lb.PortID, ids); err != nil {
				return cloud.AppError(err, "Could not change the security groups in OpenStack")
			}
			portDone, view.Changed = true, true
		}
		return s.repo.SetSecurityGroups(ctx, scope, id, ids)
	})
	if err != nil {
		if portDone {
			// Recording failed after the port changed: put the port back, so nothing changed.
			undo := context.WithoutCancel(ctx)
			if uerr := s.provider.SetPortSecurityGroups(undo, scope.ProjectID, scope.RegionID, lb.PortID, before); uerr != nil {
				logrus.WithError(uerr).WithField("lb_id", id).Error("Could not put the port's security groups back after a failed change; the next read shows the port as it is")
			}
		}
		return nil, err
	}
	if view.Changed {
		logrus.WithFields(logrus.Fields{"lb_id": id, "project_id": scope.ProjectID, "security_group_ids": view.SecurityGroupIDs}).Info("Changed load balancer security groups")
	}
	return view, nil
}

func nonNilIDs(ids []string) []string {
	if ids == nil {
		return []string{}
	}
	return ids
}

// --- Handlers ---

func (h *Handler) writeGroups(w http.ResponseWriter, r *http.Request, view *SecurityGroupsView, err error, msg string) {
	if err != nil {
		writeErr(w, r, err)
		return
	}
	if !view.Changed && r.Method != http.MethodGet {
		msg = "Security groups already as asked; nothing changed"
	}
	response.WriteOK(w, msg, view, nil)
}

// GetSecurityGroups godoc
//
//	@Summary		A load balancer's security groups
//	@Description	The groups on the load balancer's VM port, read from OpenStack (source "port"); the
//	@Description	saved copy is refreshed from it. Before the VM exists, the saved copy (source "record").
//	@Tags			loadbalancers
//	@Produce		json
//	@Param			project_id	query		string											true	"OpenStack project ID"
//	@Param			region_id	query		string											true	"Region ID"
//	@Param			lb_id		path		string											true	"Load balancer ID"
//	@Success		200			{object}	response.SuccessBody{data=SecurityGroupsView}	"Security groups fetched"
//	@Failure		404			{object}	response.ErrorBody								"Not found in this project and region (NOT_FOUND)"
//	@Security		BearerAuth
//	@Router			/api/v1/lbs/{lb_id}/security-groups [get]
func (h *Handler) GetSecurityGroups(w http.ResponseWriter, r *http.Request) {
	scope, ok := scopeOf(w, r)
	if !ok {
		return
	}
	view, err := h.svc.SecurityGroups(r.Context(), scope, chi.URLParam(r, "lb_id"))
	h.writeGroups(w, r, view, err, "Security groups fetched")
}

// SetSecurityGroups godoc
//
//	@Summary		Replace a load balancer's security groups
//	@Description	Puts exactly these groups (1 to 10 of the project's) on the load balancer's VM port. Applies
//	@Description	at once; the VM keeps running and keeps its IP. Groups taken off are not deleted.
//	@Description	Idempotent: the list the port already has changes nothing (changed=false). All or nothing:
//	@Description	every group is checked first. Only while ACTIVE.
//	@Tags			loadbalancers
//	@Accept			json
//	@Produce		json
//	@Param			project_id	query		string											true	"OpenStack project ID"
//	@Param			region_id	query		string											true	"Region ID"
//	@Param			lb_id		path		string											true	"Load balancer ID"
//	@Param			body		body		SecurityGroupsRequest							true	"Groups"
//	@Success		200			{object}	response.SuccessBody{data=SecurityGroupsView}	"Security groups changed (or already so)"
//	@Failure		404			{object}	response.ErrorBody								"Not found in this project and region (NOT_FOUND)"
//	@Failure		409			{object}	response.ErrorBody								"Not ACTIVE, or no group left (CONFLICT)"
//	@Failure		422			{object}	response.ErrorBody								"Too many, or not in the project (VALIDATION_ERROR)"
//	@Failure		502			{object}	response.ErrorBody								"OpenStack call failed (CLOUD_ERROR)"
//	@Security		BearerAuth
//	@Router			/api/v1/lbs/{lb_id}/security-groups [put]
func (h *Handler) SetSecurityGroups(w http.ResponseWriter, r *http.Request) {
	scope, ok := scopeOf(w, r)
	if !ok {
		return
	}
	var req SecurityGroupsRequest
	if err := response.DecodeJSON(w, r, &req); err != nil {
		writeErr(w, r, err)
		return
	}
	view, err := h.svc.SetSecurityGroups(r.Context(), scope, chi.URLParam(r, "lb_id"), req)
	h.writeGroups(w, r, view, err, "Security groups changed")
}

// AttachSecurityGroup godoc
//
//	@Summary		Attach a security group to a load balancer
//	@Description	Adds one of the project's groups to the load balancer's VM port. Applies at once.
//	@Description	Idempotent: already attached changes nothing (changed=false). Only while ACTIVE.
//	@Tags			loadbalancers
//	@Produce		json
//	@Param			project_id	query		string											true	"OpenStack project ID"
//	@Param			region_id	query		string											true	"Region ID"
//	@Param			lb_id		path		string											true	"Load balancer ID"
//	@Param			sg_id		path		string											true	"Security group ID"
//	@Success		200			{object}	response.SuccessBody{data=SecurityGroupsView}	"Attached (or already attached)"
//	@Failure		404			{object}	response.ErrorBody								"Not found in this project and region (NOT_FOUND)"
//	@Failure		409			{object}	response.ErrorBody								"Not ACTIVE (CONFLICT)"
//	@Failure		422			{object}	response.ErrorBody								"Group not in the project, or 10 already (VALIDATION_ERROR)"
//	@Failure		502			{object}	response.ErrorBody								"OpenStack call failed (CLOUD_ERROR)"
//	@Security		BearerAuth
//	@Router			/api/v1/lbs/{lb_id}/security-groups/{sg_id} [post]
func (h *Handler) AttachSecurityGroup(w http.ResponseWriter, r *http.Request) {
	scope, ok := scopeOf(w, r)
	if !ok {
		return
	}
	view, err := h.svc.AttachSecurityGroup(r.Context(), scope, chi.URLParam(r, "lb_id"), chi.URLParam(r, "sg_id"))
	h.writeGroups(w, r, view, err, "Security group attached")
}

// DetachSecurityGroup godoc
//
//	@Summary		Remove a security group from a load balancer
//	@Description	Takes a group off the load balancer's VM port; the group itself is not deleted. Applies
//	@Description	at once. Idempotent: not attached changes nothing (changed=false). The last group cannot
//	@Description	be removed (OpenStack would block all traffic). Only while ACTIVE.
//	@Tags			loadbalancers
//	@Produce		json
//	@Param			project_id	query		string											true	"OpenStack project ID"
//	@Param			region_id	query		string											true	"Region ID"
//	@Param			lb_id		path		string											true	"Load balancer ID"
//	@Param			sg_id		path		string											true	"Security group ID"
//	@Success		200			{object}	response.SuccessBody{data=SecurityGroupsView}	"Removed (or was not attached)"
//	@Failure		404			{object}	response.ErrorBody								"Not found in this project and region (NOT_FOUND)"
//	@Failure		409			{object}	response.ErrorBody								"Not ACTIVE, or the last group (CONFLICT)"
//	@Failure		502			{object}	response.ErrorBody								"OpenStack call failed (CLOUD_ERROR)"
//	@Security		BearerAuth
//	@Router			/api/v1/lbs/{lb_id}/security-groups/{sg_id} [delete]
func (h *Handler) DetachSecurityGroup(w http.ResponseWriter, r *http.Request) {
	scope, ok := scopeOf(w, r)
	if !ok {
		return
	}
	view, err := h.svc.DetachSecurityGroup(r.Context(), scope, chi.URLParam(r, "lb_id"), chi.URLParam(r, "sg_id"))
	h.writeGroups(w, r, view, err, "Security group removed")
}
