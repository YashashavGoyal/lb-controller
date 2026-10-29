package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestRateLimiter_KeysOnIPNotPort(t *testing.T) {
	rl := NewRateLimiter(1, 2)
	h := rl.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))

	codes := []int{}
	for _, addr := range []string{"203.0.113.7:50001", "203.0.113.7:50002", "203.0.113.7:50003"} {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = addr
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		codes = append(codes, rec.Code)
	}

	if codes[2] != http.StatusTooManyRequests {
		t.Fatalf("expected third request from the same IP on a new port to be limited, got %v", codes)
	}
}

func TestRateLimiter_SweepsIdleClients(t *testing.T) {
	now := time.Now()
	rl := NewRateLimiter(10, 5)
	rl.now = func() time.Time { return now }

	rl.Allow("198.51.100.1")
	rl.Allow("198.51.100.2")

	now = now.Add(2 * sweepInterval)
	rl.Allow("198.51.100.3")

	if len(rl.buckets) != 1 {
		t.Fatalf("expected idle buckets to be swept, have %d", len(rl.buckets))
	}
}
