package domain

import (
	"errors"
	"fmt"
)

var (
	ErrNotFound               = errors.New("resource not found")
	ErrAlreadyExists          = errors.New("resource already exists")
	ErrInvalidInput           = errors.New("invalid input data")
	ErrInvalidStateTransition = errors.New("invalid state transition")
	ErrProviderFailure        = errors.New("infrastructure provider operation failed")
	ErrIdempotencyConflict    = errors.New("concurrent request with same idempotency key")
)

// ValidationError represents field-level validation errors.
type ValidationError struct {
	Field   string `json:"field"`
	Message string `json:"message"`
}

func (e ValidationError) Error() string {
	return fmt.Sprintf("field '%s': %s", e.Field, e.Message)
}
