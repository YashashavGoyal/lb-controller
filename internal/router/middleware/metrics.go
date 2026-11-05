package middleware

import (
	"net/http"
	"sync/atomic"
)

// RequestCounter counts every request for the lb_control_plane_requests_total metric.
type RequestCounter struct {
	total atomic.Uint64
}

func NewRequestCounter() *RequestCounter {
	return &RequestCounter{}
}

func (c *RequestCounter) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.total.Add(1)
		next.ServeHTTP(w, r)
	})
}

// Total returns the number of requests seen so far.
func (c *RequestCounter) Total() uint64 {
	return c.total.Load()
}
