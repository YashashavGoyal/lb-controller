package health_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	logtest "github.com/sirupsen/logrus/hooks/test"

	"github.com/lb/control-plane/internal/handlers/health"
)

type pinger struct{ err error }

func (p pinger) Ping(context.Context) error { return p.err }

func TestReadiness(t *testing.T) {
	cases := []struct {
		name   string
		db     error
		status int
		state  string
	}{
		{"database up", nil, http.StatusOK, "READY"},
		{"database down", errors.New("connection refused"), http.StatusServiceUnavailable, "NOT_READY"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := health.NewHandler(health.Deps{DB: pinger{tc.db}, CurrentRevision: func() int64 { return 9 }})
			rec := httptest.NewRecorder()
			h.Readiness(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))

			var body struct {
				Data    health.Status `json:"data"`
				Details health.Status `json:"details"`
				Code    string        `json:"code"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			st := body.Data
			if rec.Code != http.StatusOK {
				st = body.Details
				if body.Code != "SERVICE_UNAVAILABLE" {
					t.Fatalf("expected SERVICE_UNAVAILABLE, got %s", rec.Body.String())
				}
			}
			if rec.Code != tc.status || st.Status != tc.state || st.CurrentRevision != 9 {
				t.Fatalf("got %d %s", rec.Code, rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), "connection refused") {
				t.Fatalf("readiness must not expose the raw database error, got %s", rec.Body.String())
			}
			if rec.Code != http.StatusOK {
				// The documented 503 shape (swagger_types.go) must match the real body.
				dec := json.NewDecoder(strings.NewReader(rec.Body.String()))
				dec.DisallowUnknownFields()
				if err := dec.Decode(&health.NotReadyResponse{}); err != nil {
					t.Fatalf("503 body does not match NotReadyResponse: %v", err)
				}
			}
		})
	}
}

func TestReadiness_WarnsOncePerMinute(t *testing.T) {
	hook := logtest.NewGlobal()
	defer hook.Reset()

	h := health.NewHandler(health.Deps{DB: pinger{errors.New("connection refused")}})
	for range 5 {
		h.Readiness(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/readyz", nil))
	}
	warnings := 0
	for _, e := range hook.AllEntries() {
		if strings.Contains(e.Message, "Readiness check failed") {
			warnings++
		}
	}
	if warnings != 1 {
		t.Fatalf("expected 1 warning for 5 failed probes within a minute, got %d", warnings)
	}
}
