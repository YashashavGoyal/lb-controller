package apperror_test

import (
	"errors"
	"net/http"
	"testing"

	"github.com/lb/control-plane/internal/apperror"
)

func TestErrorText(t *testing.T) {
	cause := errors.New("route name cannot be empty")
	cases := []struct {
		name string
		err  *apperror.AppError
		want string
	}{
		{"no cause", apperror.NotFound("Route not found"), "Route not found"},
		{"message built from cause", &apperror.AppError{Message: "invalid input data: " + cause.Error(), Err: cause}, "invalid input data: route name cannot be empty"},
		{"wrap", apperror.Wrap(cause, http.StatusUnprocessableEntity, "X"), "route name cannot be empty"},
		{"separate cause", &apperror.AppError{Message: "Request failed", Err: cause}, "Request failed: route name cannot be empty"},
	}
	for _, tc := range cases {
		if got := tc.err.Error(); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}
