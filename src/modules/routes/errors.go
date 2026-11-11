package routes

import (
	"errors"
	"net/http"

	"github.com/lb/control-plane/internal/apperror"
)

// Error codes specific to this module.
const (
	CodeConfigRejected    = "CONFIG_REJECTED"
	CodeNoConfigPublished = "NO_CONFIG_PUBLISHED"
)

// ErrRouteNotFound is returned when no route has the requested ID.
var ErrRouteNotFound = apperror.NotFound("Route not found")

// ErrNoRevision is returned by the repository when no config revision has been published.
// It is internal: services translate it before it reaches a handler.
var ErrNoRevision = errors.New("no config has been published yet")

// ErrNoConfigPublished reports that no config revision exists yet. It is 503 everywhere
// (preview and the pods' config endpoint): the state is temporary, and a 503 makes Caddy
// treat the fetch as failed, keep its current config and retry next interval.
func ErrNoConfigPublished() *apperror.AppError {
	return apperror.New(http.StatusServiceUnavailable, "No config has been published yet", CodeNoConfigPublished)
}

func errInvalidRoute(err error) *apperror.AppError {
	ae := apperror.Validation("invalid input data: " + err.Error())
	ae.Err = err
	return ae
}

func errHostConflict(message string) *apperror.AppError {
	return apperror.Conflict("conflicts with an existing resource: " + message)
}

// errConfigRejected reports a compiled config that Caddy would not load. Nothing was saved.
func errConfigRejected(err error) *apperror.AppError {
	return apperror.Wrap(err, http.StatusUnprocessableEntity, CodeConfigRejected)
}
