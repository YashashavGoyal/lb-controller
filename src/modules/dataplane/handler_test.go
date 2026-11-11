package dataplane_test

import (
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/lb/control-plane/src/modules/dataplane"
	"github.com/lb/control-plane/src/modules/routes"
)

const testToken = "test-dataplane-token"

func newRouter(revs *fakeRevisions) http.Handler {
	svc := dataplane.NewService(revs, newFakePods(), pollInterval)
	r := chi.NewRouter()
	r.Route("/api/v1", func(r chi.Router) {
		dataplane.MountRoutes(r, dataplane.RouteDeps{Handler: dataplane.NewHandler(svc), Token: testToken})
	})
	return r
}

func get(h http.Handler, path string, header map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	for k, v := range header {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestConfig_RequiresToken(t *testing.T) {
	h := newRouter(&fakeRevisions{rev: &routes.ConfigRevision{RevisionNumber: 7, CompiledJSON: `{"apps":{}}`}})

	for _, hdr := range []map[string]string{nil, {"Authorization": "Bearer wrong"}} {
		if rec := get(h, "/api/v1/dataplane/config", hdr); rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 with %v, got %d", hdr, rec.Code)
		}
	}

	rec := get(h, "/api/v1/dataplane/config", map[string]string{"Authorization": "Bearer " + testToken})
	if rec.Code != http.StatusOK || rec.Header().Get("X-Config-Revision") != "7" {
		t.Fatalf("expected config revision 7, got %d %q", rec.Code, rec.Header().Get("X-Config-Revision"))
	}
	// Caddy loads the body as-is, so it must be the raw config, not an envelope.
	if rec.Body.String() != `{"apps":{}}` {
		t.Fatalf("expected the raw config, got %s", rec.Body.String())
	}
}

func TestConfig_Gzip(t *testing.T) {
	h := newRouter(&fakeRevisions{rev: &routes.ConfigRevision{RevisionNumber: 1, CompiledJSON: `{"apps":{}}`}})
	rec := get(h, "/api/v1/dataplane/config", map[string]string{"Authorization": "Bearer " + testToken, "Accept-Encoding": "gzip"})
	gz, err := gzip.NewReader(rec.Body)
	if err != nil {
		t.Fatalf("expected a gzip body: %v", err)
	}
	if body, _ := io.ReadAll(gz); string(body) != `{"apps":{}}` {
		t.Fatalf("unexpected body %q", body)
	}
}

func TestConfig_NothingPublished(t *testing.T) {
	h := newRouter(&fakeRevisions{})
	rec := get(h, "/api/v1/dataplane/config", map[string]string{"Authorization": "Bearer " + testToken})
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 so Caddy keeps its config and retries, got %d", rec.Code)
	}
}

func TestPods_Envelope(t *testing.T) {
	h := newRouter(&fakeRevisions{rev: &routes.ConfigRevision{RevisionNumber: 3}})
	rec := get(h, "/api/v1/dataplane/pods", nil) // dashboard endpoint: no token
	var body struct {
		Success bool              `json:"success"`
		Data    dataplane.Rollout `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || rec.Code != http.StatusOK || !body.Success || body.Data.CurrentRevision != 3 {
		t.Fatalf("unexpected pods response %d %s", rec.Code, rec.Body.String())
	}
}
