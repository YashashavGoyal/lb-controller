package middleware

import (
	"net/http"
	"net/netip"

	chimw "github.com/go-chi/chi/v5/middleware"
	"github.com/go-chi/cors"
)

// CoreOptions configures the global middleware chain.
type CoreOptions struct {
	AllowedOrigins []string
	RequestCounter *RequestCounter // nil disables request counting
	TrustedProxies []netip.Prefix  // proxies whose X-Forwarded-For is believed
}

// Core is the global middleware chain, outermost first: recover, client IP for logs, request ID,
// request logging, request counting and CORS. There is no rate limiting yet (roadmap #52).
func Core(opts CoreOptions) []func(http.Handler) http.Handler {
	chain := []func(http.Handler) http.Handler{
		Recovery,
		RealIP(opts.TrustedProxies),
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
	)
}
