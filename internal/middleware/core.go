package middleware

import (
	"net/http"

	chimw "github.com/go-chi/chi/v5/middleware"
	"github.com/go-chi/cors"
)

// CoreOptions configures the global middleware chain.
type CoreOptions struct {
	AllowedOrigins []string
	RateLimitRPS   float64
	RateLimitBurst int
	RequestCounter *RequestCounter // nil disables request counting
}

// Core is the global middleware chain, outermost first: recover, request ID, request
// logging, request counting, CORS and per-IP throttling.
func Core(opts CoreOptions) []func(http.Handler) http.Handler {
	chain := []func(http.Handler) http.Handler{
		Recovery,
		chimw.RequestID,
		EchoRequestID,
		Logger,
	}
	if opts.RequestCounter != nil {
		chain = append(chain, opts.RequestCounter.Middleware)
	}
	return append(chain,
		cors.Handler(cors.Options{
			AllowedOrigins: opts.AllowedOrigins,
			AllowedMethods: []string{"GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"},
			AllowedHeaders: []string{"Content-Type", "Authorization", "X-Request-ID", "Idempotency-Key"},
			ExposedHeaders: []string{"X-Request-ID", "Content-Length"},
		}),
		NewRateLimiter(opts.RateLimitRPS, opts.RateLimitBurst).Middleware,
	)
}
