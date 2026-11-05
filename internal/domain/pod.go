package domain

import "time"

// DataPlanePod is the last config fetch seen from one Caddy pod, shared by every controller instance.
type DataPlanePod struct {
	Name       string
	Revision   int64 // revision the pod reported running
	RemoteAddr string
	LastSeen   time.Time
}
