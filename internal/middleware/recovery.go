package middleware

import (
	"fmt"
	"net/http"
	"runtime/debug"

	"github.com/sirupsen/logrus"

	"github.com/lb/control-plane/internal/apperror"
	"github.com/lb/control-plane/internal/http/response"
)

// Recovery turns a panic in a handler into a logged 500 instead of a dropped connection.
func Recovery(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				stack := string(debug.Stack())
				logrus.WithFields(logrus.Fields{
					"panic": fmt.Sprintf("%v", rec),
					"stack": stack,
					"path":  r.URL.Path,
				}).Error("Unhandled panic in HTTP handler")

				response.WriteError(w, http.StatusInternalServerError, "An unexpected server error occurred.", apperror.CodeInternal, nil)
			}
		}()

		next.ServeHTTP(w, r)
	})
}
