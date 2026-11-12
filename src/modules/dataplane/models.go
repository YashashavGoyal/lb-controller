// Package dataplane serves published configs to the Caddy pods and tracks their rollout.
package dataplane

import "time"

// Pod is the last config fetch seen from one Caddy pod, shared by every controller instance.
type Pod struct {
	LBID       string // load balancer the pod serves
	Name       string
	Revision   int64 // revision the pod reported running
	RemoteAddr string
	LastSeen   time.Time
}

// Pod states shown in the API and UI.
const (
	PodCurrent  = "current"  // running the newest revision
	PodUpdating = "updating" // fetched recently but still on an older revision
	PodStale    = "stale"    // has not fetched for a while
)

// PodStatus is what the controller knows about one data-plane pod.
type PodStatus struct {
	LBID       string    `json:"lb_id"`
	Name       string    `json:"name"`
	Revision   int64     `json:"revision"`
	LastSeen   time.Time `json:"last_seen"`
	RemoteAddr string    `json:"remote_addr"`
	State      string    `json:"state" enums:"current,updating,stale"`
}

// Rollout is how far a load balancer's newest revision has reached its pods.
type Rollout struct {
	CurrentRevision int64       `json:"current_revision"`
	Pods            []PodStatus `json:"pods"`
	Updated         int         `json:"updated"`
	Total           int         `json:"total"`
}
