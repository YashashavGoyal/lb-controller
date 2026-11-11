package middleware

import (
	"crypto/subtle"
	"net/http"
	"strings"

	"github.com/lb/control-plane/internal/apperror"
	"github.com/lb/control-plane/internal/http/response"
)

// BearerToken guards service-to-service routes (no user JWT): it rejects requests whose
// Authorization header does not carry the expected bearer token. An empty token rejects
// every request.
func BearerToken(token string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			if !ok || token == "" || subtle.ConstantTimeCompare([]byte(got), []byte(token)) != 1 {
				response.WriteError(w, http.StatusUnauthorized, "A valid data-plane token is required", apperror.CodeUnauthorized, nil)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
