// Package tenant carries who a request acts for: the OpenStack project and region from the
// query string, and the load balancer the request is about once it has been checked to
// belong to that project.
package tenant

import (
	"context"
	"net/http"
	"regexp"

	"github.com/lb/control-plane/internal/apperror"
	"github.com/lb/control-plane/internal/http/response"
)

// Query parameters the platform sends with every request, like its own cloud APIs do
// (e.g. /api/cloud/instances?region_id=1&project_id=<uuid>).
const (
	ProjectParam = "project_id"
	RegionParam  = "region_id"
)

// Scope is the OpenStack project and region a request acts for.
type Scope struct {
	ProjectID string
	RegionID  string
}

type scopeKey struct{}
type lbKey struct{}

// validID accepts OpenStack project IDs (32 hex characters), numeric region IDs and similar.
var validID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// ValidID reports whether s is a well-formed OpenStack ID: 1-64 letters, digits, '-' or '_'.
func ValidID(s string) bool { return validID.MatchString(s) }

// Middleware reads the project and region from the query string and rejects requests
// without them. It is the only place that knows where they come from, so moving them to a
// header or a token claim later only changes this function.
func Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		scope := Scope{ProjectID: q.Get(ProjectParam), RegionID: q.Get(RegionParam)}
		for _, p := range [...]struct{ name, value string }{{ProjectParam, scope.ProjectID}, {RegionParam, scope.RegionID}} {
			if !validID.MatchString(p.value) {
				response.WriteError(w, http.StatusBadRequest,
					"Query parameter "+p.name+" is required (letters, digits, '-' or '_', at most 64 characters)",
					apperror.CodeValidation, map[string]string{"param": p.name})
				return
			}
		}
		next.ServeHTTP(w, r.WithContext(WithScope(r.Context(), scope)))
	})
}

// WithScope returns ctx carrying scope.
func WithScope(ctx context.Context, scope Scope) context.Context {
	return context.WithValue(ctx, scopeKey{}, scope)
}

// FromContext returns the scope Middleware stored, and false outside it.
func FromContext(ctx context.Context) (Scope, bool) {
	s, ok := ctx.Value(scopeKey{}).(Scope)
	return s, ok
}

// WithLB returns ctx carrying the ID of a load balancer already checked to belong to the scope.
func WithLB(ctx context.Context, lbID string) context.Context {
	return context.WithValue(ctx, lbKey{}, lbID)
}

// LBFrom returns the checked load balancer ID, or "" if none was stored.
func LBFrom(ctx context.Context) string {
	id, _ := ctx.Value(lbKey{}).(string)
	return id
}
