package middleware_test

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/lb/control-plane/internal/middleware"
)

func TestRealIP(t *testing.T) {
	gateway := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}
	cases := []struct {
		name    string
		trusted []netip.Prefix
		peer    string
		xff     []string
		want    string
	}{
		{"no trusted proxies: header ignored", nil, "10.0.0.5:1234", []string{"203.0.113.9"}, "10.0.0.5"},
		{"untrusted peer cannot spoof", gateway, "198.51.100.7:1234", []string{"203.0.113.9"}, "198.51.100.7"},
		{"trusted gateway", gateway, "10.0.0.5:1234", []string{"203.0.113.9"}, "203.0.113.9"},
		{"client-forged entries on the left are skipped", gateway, "10.0.0.5:1234", []string{"1.2.3.4, 203.0.113.9"}, "203.0.113.9"},
		{"trusted hops on the right are skipped", gateway, "10.0.0.5:1234", []string{"203.0.113.9, 10.0.0.6"}, "203.0.113.9"},
		{"several headers", gateway, "10.0.0.5:1234", []string{"203.0.113.9", "10.0.0.6"}, "203.0.113.9"},
		{"no header", gateway, "10.0.0.5:1234", nil, "10.0.0.5"},
		{"malformed header", gateway, "10.0.0.5:1234", []string{"not-an-ip"}, "10.0.0.5"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got, remote string
			h := middleware.RealIP(tc.trusted)(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				got, remote = middleware.ClientIP(r), r.RemoteAddr
			}))
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.RemoteAddr = tc.peer
			for _, v := range tc.xff {
				req.Header.Add("X-Forwarded-For", v)
			}
			h.ServeHTTP(httptest.NewRecorder(), req)
			if got != tc.want {
				t.Fatalf("got %s, want %s", got, tc.want)
			}
			if remote != tc.peer {
				t.Fatalf("RealIP is for logs only and must not change RemoteAddr: got %s, want %s", remote, tc.peer)
			}
		})
	}
}
