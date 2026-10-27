package middleware

import (
	"net/http"
	"sync"
	"time"
)

type RateLimiter struct {
	mu     sync.Mutex
	rps    float64
	burst  int
	tokens map[string]float64
	last   map[string]time.Time
}

func NewRateLimiter(rps float64, burst int) *RateLimiter {
	return &RateLimiter{
		rps:    rps,
		burst:  burst,
		tokens: make(map[string]float64),
		last:   make(map[string]time.Time),
	}
}

func (rl *RateLimiter) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := r.RemoteAddr
		rl.mu.Lock()
		now := time.Now()

		lastTime, exists := rl.last[ip]
		if !exists {
			rl.tokens[ip] = float64(rl.burst)
			lastTime = now
		}

		elapsed := now.Sub(lastTime).Seconds()
		rl.last[ip] = now
		rl.tokens[ip] += elapsed * rl.rps
		if rl.tokens[ip] > float64(rl.burst) {
			rl.tokens[ip] = float64(rl.burst)
		}

		if rl.tokens[ip] < 1.0 {
			rl.mu.Unlock()
			w.Header().Set("Retry-After", "1")
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"title":"Too Many Requests","status":429,"detail":"Rate limit threshold exceeded. Please retry shortly."}`))
			return
		}

		rl.tokens[ip] -= 1.0
		rl.mu.Unlock()

		next.ServeHTTP(w, r)
	})
}
