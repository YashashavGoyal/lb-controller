package middleware

import (
	"fmt"
	"net/http"
	"runtime/debug"

	chimw "github.com/go-chi/chi/v5/middleware"
	"github.com/sirupsen/logrus"

	"github.com/lb/control-plane/internal/apperror"
	"github.com/lb/control-plane/internal/http/response"
)

// Recovery turns a panic in a handler into a logged 500 instead of a dropped connection.
//
// If the handler had already started its response, a 500 can no longer be sent: appending
// an error body would corrupt what the client receives (e.g. a half-written gzip config), so
// the connection is aborted instead and the client sees a failed request. http.ErrAbortHandler
// is a deliberate abort, not a crash, and is passed on to net/http unlogged.
func Recovery(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ww := chimw.NewWrapResponseWriter(w, r.ProtoMajor)
		defer func() {
			rec := recover()
			if rec == nil {
				return
			}
			if rec == http.ErrAbortHandler {
				panic(rec)
			}
			started := ww.Status() != 0 || ww.BytesWritten() > 0
			logrus.WithFields(logrus.Fields{
				"panic":            fmt.Sprintf("%v", rec),
				"stack":            string(debug.Stack()),
				"path":             r.URL.Path,
				"response_started": started,
			}).Error("Unhandled panic in HTTP handler")

			if started {
				panic(http.ErrAbortHandler)
			}
			response.WriteError(ww, http.StatusInternalServerError, "An unexpected server error occurred.", apperror.CodeInternal, nil)
		}()

		next.ServeHTTP(ww, r)
	})
}
