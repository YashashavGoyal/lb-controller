package domain

import (
	"fmt"
)

// State represents the lifecycle phase of a load balancer.
type State string

const (
	StatePending      State = "PENDING"
	StateProvisioning State = "PROVISIONING"
	StateActive       State = "ACTIVE"
	StateUpdating     State = "UPDATING"
	StateFailed       State = "FAILED"
	StateDeleting     State = "DELETING"
	StateDeleted      State = "DELETED"
)

// validTransitions defines permissible state changes.
var validTransitions = map[State]map[State]bool{
	StatePending: {
		StateProvisioning: true,
		StateFailed:       true,
		StateDeleting:     true,
	},
	StateProvisioning: {
		StateActive:   true,
		StateFailed:   true,
		StateDeleting: true,
	},
	StateActive: {
		StateUpdating: true,
		StateDeleting: true,
		StateFailed:   true, // Health checks or drift detection failed
	},
	StateUpdating: {
		StateActive:   true,
		StateFailed:   true,
		StateDeleting: true,
	},
	StateFailed: {
		StateProvisioning: true, // Retry
		StateUpdating:     true, // Fix config
		StateDeleting:     true,
	},
	StateDeleting: {
		StateDeleted: true,
		StateFailed:  true, // Deletion failure in provider
	},
	StateDeleted: {}, // Terminal state
}

// CanTransition checks if moving from current state to target state is legal.
func (s State) CanTransition(to State) bool {
	if s == to {
		return true // No-op transition
	}
	allowed, exists := validTransitions[s]
	if !exists {
		return false
	}
	return allowed[to]
}

// Transition performs state check and returns error if forbidden.
func (s State) Transition(to State) (State, error) {
	if !s.CanTransition(to) {
		return s, fmt.Errorf("%w: cannot transition from %s to %s", ErrInvalidStateTransition, s, to)
	}
	return to, nil
}

// IsTerminal returns true if the state cannot transition further.
func (s State) IsTerminal() bool {
	return s == StateDeleted
}
