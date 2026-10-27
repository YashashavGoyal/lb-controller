package middleware

import (
	"fmt"
	"log/slog"
	"net/http"
	"runtime/debug"
)

func Recovery(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				stack := string(debug.Stack())
				slog.Error("Unhandled panic in HTTP handler",
					"panic", fmt.Sprintf("%v", rec),
					"stack", stack,
					"path", r.URL.Path,
				)

				w.Header().Set("Content-Type", "application/problem+json")
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"title":"Internal Server Error","status":500,"detail":"An unexpected server error occurred."}`))
			}
		}()

		next.ServeHTTP(w, r)
	})
}
