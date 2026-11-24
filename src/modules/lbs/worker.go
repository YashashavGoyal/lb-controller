package lbs

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"sync"
	"time"

	"github.com/sirupsen/logrus"

	"github.com/lb/control-plane/internal/cloud"
)

// JobStore is the persistence the worker depends on. Repository implements it. Every write
// is checked against the lease owner, so a replica that lost its lease changes nothing.
type JobStore interface {
	Claim(ctx context.Context, owner string, lease time.Duration) (*LoadBalancer, error)
	Renew(ctx context.Context, id, owner string, lease time.Duration) error
	SaveResources(ctx context.Context, id, owner string, res cloud.Resources) (string, error)
	Finish(ctx context.Context, id, owner, from, to, msg string) error
	RetryLater(ctx context.Context, id, owner, msg string, after time.Duration) error
	ForgetSecurityGroup(ctx context.Context, id, owner, groupID string) error
	Remove(ctx context.Context, id, owner string) error
}

// WorkerConfig tunes the Worker. Zero values take the defaults.
type WorkerConfig struct {
	Lease         time.Duration // how long a claim lasts without renewal (default 2m)
	Interval      time.Duration // how often to look for work when not kicked (default 5s)
	Concurrency   int           // load balancers worked on at once (default 4)
	CreateTimeout time.Duration // a create that takes longer fails (default 15m)
	DeleteRetry   time.Duration // wait before retrying a failed delete (default 30s)
	// UserData returns the cloud-init script for the VM of lbID.
	UserData func(lbID string) ([]byte, error)
}

func (c *WorkerConfig) defaults() {
	if c.Lease <= 0 {
		c.Lease = 2 * time.Minute
	}
	if c.Interval <= 0 {
		c.Interval = 5 * time.Second
	}
	if c.Concurrency <= 0 {
		c.Concurrency = 4
	}
	if c.CreateTimeout <= 0 {
		c.CreateTimeout = 15 * time.Minute
	}
	if c.DeleteRetry <= 0 {
		c.DeleteRetry = 30 * time.Second
	}
	if c.UserData == nil {
		c.UserData = func(string) ([]byte, error) { return nil, nil }
	}
}

// Worker creates and deletes load balancer VMs in the background. Every replica runs one;
// they share the work through leases in the database (Claim), so each load balancer is worked
// on by one replica at a time, and work a crashed replica left is resumed once its lease ends.
type Worker struct {
	store    JobStore
	provider cloud.Provider
	config   ConfigPublisher
	cfg      WorkerConfig
	owner    string
	kick     chan struct{}
	slots    chan struct{}
	wg       sync.WaitGroup
}

func NewWorker(store JobStore, provider cloud.Provider, config ConfigPublisher, cfg WorkerConfig) *Worker {
	cfg.defaults()
	host, _ := os.Hostname()
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	owner := host + "-" + hex.EncodeToString(b)
	if len(owner) > 64 {
		owner = owner[len(owner)-64:]
	}
	return &Worker{
		store: store, provider: provider, config: config, cfg: cfg, owner: owner,
		kick:  make(chan struct{}, 1),
		slots: make(chan struct{}, cfg.Concurrency),
	}
}

// Kick makes the worker look for work now.
func (w *Worker) Kick() {
	select {
	case w.kick <- struct{}{}:
	default:
	}
}

// Run works until ctx is cancelled, then waits for running jobs to release their leases.
func (w *Worker) Run(ctx context.Context) {
	logrus.WithFields(logrus.Fields{"owner": w.owner, "provider": w.provider.Name()}).Info("Provisioning worker started")
	ticker := time.NewTicker(w.cfg.Interval)
	defer ticker.Stop()
	for {
		w.claimAll(ctx)
		select {
		case <-ctx.Done():
			w.wg.Wait()
			return
		case <-ticker.C:
		case <-w.kick:
		}
	}
}

// claimAll starts a job for each claimable load balancer while slots are free.
func (w *Worker) claimAll(ctx context.Context) {
	for ctx.Err() == nil {
		select {
		case w.slots <- struct{}{}:
		default:
			return // all slots busy; a finishing job kicks
		}
		lb, err := w.store.Claim(ctx, w.owner, w.cfg.Lease)
		if err != nil || lb == nil {
			<-w.slots
			if err != nil && ctx.Err() == nil {
				logrus.WithError(err).Error("Could not claim provisioning work")
			}
			return
		}
		w.wg.Add(1)
		go func() {
			defer w.wg.Done()
			defer func() { <-w.slots; w.Kick() }()
			w.process(ctx, lb)
		}()
	}
}

func (w *Worker) process(ctx context.Context, lb *LoadBalancer) {
	jobCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	j := &job{w: w, lb: lb}
	go j.keepLease(jobCtx, cancel)

	switch lb.State {
	case StatePendingCreate:
		w.create(jobCtx, ctx, j)
	case StatePendingDelete:
		w.delete(jobCtx, ctx, j)
	}
}

// job is one claimed load balancer. Every store call that gives up the lease goes through
// end, and renewals check ended under the same lock, so the lease is never renewed after
// the job let it go (which would look like a lost lease).
type job struct {
	w  *Worker
	lb *LoadBalancer

	mu    sync.Mutex
	ended bool
}

func (j *job) end(fn func() error) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.ended = true
	return fn()
}

func (j *job) finish(ctx context.Context, from, to, msg string) error {
	return j.end(func() error { return j.w.store.Finish(ctx, j.lb.ID, j.w.owner, from, to, msg) })
}

func (j *job) retryLater(ctx context.Context, msg string, after time.Duration) error {
	return j.end(func() error { return j.w.store.RetryLater(ctx, j.lb.ID, j.w.owner, msg, after) })
}

func (j *job) remove(ctx context.Context) error {
	return j.end(func() error { return j.w.store.Remove(ctx, j.lb.ID, j.w.owner) })
}

// release gives up the lease after the job was interrupted (shutdown, or a failed write), so
// the work is picked up again at once.
func (j *job) release() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = j.retryLater(ctx, j.lb.Error, 0)
}

// keepLease renews the lease until ctx ends or the job gives it up; if it is lost, cancel
// stops the job.
func (j *job) keepLease(ctx context.Context, cancel context.CancelFunc) {
	t := time.NewTicker(j.w.cfg.Lease / 3)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			j.mu.Lock()
			if j.ended {
				j.mu.Unlock()
				return
			}
			err := j.w.store.Renew(ctx, j.lb.ID, j.w.owner, j.w.cfg.Lease)
			j.mu.Unlock()
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				logrus.WithField("lb_id", j.lb.ID).WithError(err).Error("Lost lease on load balancer; stopping its job")
				cancel()
				return
			}
		}
	}
}

// spec is what the cloud provider needs to know about lb. While creating, its groups are the
// port's (none chosen: Create makes the default group; once made, it is one of them). While
// deleting, they are the groups the tenant chose to delete.
func (w *Worker) spec(lb *LoadBalancer) cloud.LBSpec {
	spec := cloud.LBSpec{LBID: lb.ID, Name: lb.Name, ProjectID: lb.ProjectID, RegionID: lb.RegionID, NetworkID: lb.NetworkID}
	if lb.State == StatePendingDelete {
		spec.DeleteSecurityGroupIDs = lb.SecurityGroupIDs
	} else {
		spec.SecurityGroupIDs, spec.OwnGroup = lb.SecurityGroupIDs, len(lb.SecurityGroupIDs) == 0
	}
	return spec
}

// errDeleteRequested stops a create when the tenant deleted the load balancer meanwhile.
var errDeleteRequested = errors.New("load balancer is being deleted")

func (w *Worker) create(ctx, parent context.Context, j *job) {
	lb := j.lb
	log := logrus.WithFields(logrus.Fields{"lb_id": lb.ID, "project_id": lb.ProjectID, "region_id": lb.RegionID})
	spec := w.spec(lb)
	var err error
	if spec.UserData, err = w.cfg.UserData(lb.ID); err != nil {
		log.WithError(err).Error("Could not build VM user data")
		_ = j.finish(ctx, StatePendingCreate, StateError, "internal error preparing the VM")
		return
	}

	save := func(ctx context.Context, res cloud.Resources) error {
		state, err := w.store.SaveResources(ctx, lb.ID, w.owner, res)
		if err != nil {
			return err
		}
		if state != StatePendingCreate {
			return errDeleteRequested
		}
		return nil
	}

	log.Info("Creating load balancer VM")
	createCtx, cancel := context.WithTimeout(ctx, w.cfg.CreateTimeout)
	res, err := w.provider.Create(createCtx, spec, lb.resources(), save)
	cancel()

	switch {
	case err == nil:
		if err = save(ctx, res); err == nil {
			err = j.finish(ctx, StatePendingCreate, StateActive, "")
		}
		if err == nil {
			log.WithFields(logrus.Fields{"server_id": res.ServerID, "floating_ip": res.FloatingIP}).Info("Load balancer VM is up")
			return
		}
		if errors.Is(err, errDeleteRequested) {
			_ = j.finish(ctx, StatePendingCreate, StateError, "")
			return // state is PENDING_DELETE: Finish only released the lease
		}
		if errors.Is(err, errLeaseLost) {
			log.Warn("Lost the lease after the VM was up; the replica that holds it now finishes the create")
			return
		}
		// The VM is fine; only recording it failed. Retry: the create resumes and finds it all made.
		log.WithError(err).Error("Could not record the new load balancer VM; retrying")
		j.release()
		return
	case errors.Is(err, errDeleteRequested):
		log.Info("Load balancer deleted while its VM was being created")
		_ = j.finish(ctx, StatePendingCreate, StateError, "")
		return
	}
	// Another replica holds the lease now and is working on these same objects: stop without
	// touching them. Cleaning up here would delete the VM it is building.
	if errors.Is(err, errLeaseLost) {
		log.Warn("Lost the lease while creating; the replica that holds it now continues")
		return
	}
	if ctx.Err() != nil {
		if parent.Err() != nil {
			j.release() // shutting down: another run resumes the create
		}
		return // otherwise the lease was lost (keepLease cancelled ctx): same as above
	}

	// The create failed: remove what was made, keep the error for the tenant.
	msg := failureMessage(err, w.cfg.CreateTimeout)
	log.WithError(err).Error("Could not create load balancer VM")
	// The default group this create made goes too: nothing ever used it.
	made := res.SecurityGroupID
	if made != "" {
		spec.DeleteSecurityGroupIDs = []string{made}
	}
	if delErr := w.provider.Delete(ctx, spec, res); delErr != nil {
		log.WithError(delErr).Error("Could not clean up after failed create; deleting the load balancer retries it")
	} else {
		res = cloud.Resources{}
		if made != "" {
			if err := w.store.ForgetSecurityGroup(ctx, lb.ID, w.owner, made); err != nil {
				log.WithError(err).Error("Could not forget the deleted security group")
			}
		}
	}
	if _, err := w.store.SaveResources(ctx, lb.ID, w.owner, res); err != nil {
		log.WithError(err).Error("Could not save resources after failed create")
	}
	_ = j.finish(ctx, StatePendingCreate, StateError, msg)
}

func (w *Worker) delete(ctx, parent context.Context, j *job) {
	lb := j.lb
	log := logrus.WithFields(logrus.Fields{"lb_id": lb.ID, "project_id": lb.ProjectID, "region_id": lb.RegionID})
	res := lb.resources()
	// A load balancer with no network never had a VM (like the pre-tenancy "default" one).
	if !res.Empty() || lb.NetworkID != "" {
		log.Info("Deleting load balancer VM")
		if err := w.provider.Delete(ctx, w.spec(lb), res); err != nil {
			if ctx.Err() != nil {
				if parent.Err() != nil {
					j.release()
				}
				return
			}
			log.WithError(err).Error("Could not delete load balancer VM; retrying")
			_ = j.retryLater(ctx, "delete failed, retrying: "+failureMessage(err, 0), w.cfg.DeleteRetry)
			return
		}
	}
	if err := j.remove(ctx); err != nil {
		log.WithError(err).Error("Could not remove deleted load balancer")
		return
	}
	w.config.Forget(lb.ID)
	log.Info("Deleted load balancer")
}

// failureMessage is what the tenant sees for err.
func failureMessage(err error, timeout time.Duration) string {
	var ue *cloud.UserError
	switch {
	case errors.As(err, &ue):
		return ue.Msg
	case errors.Is(err, context.DeadlineExceeded) && timeout > 0:
		return "timed out after " + timeout.String() + " waiting for the VM"
	}
	msg := err.Error()
	if len(msg) > 500 {
		msg = msg[:500] + "…"
	}
	return msg
}
