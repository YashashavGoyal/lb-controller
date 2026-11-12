package networks_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/lb/control-plane/internal/cloud/fake"
	"github.com/lb/control-plane/src/modules/networks"
)

func TestList(t *testing.T) {
	r := chi.NewRouter()
	networks.MountRoutes(r, networks.NewHandler(networks.NewService(fake.New(0))))

	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/networks?project_id=aaaa1111&region_id=1", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"net-aaaa1111-private"`) || !strings.Contains(rec.Body.String(), `"count":2`) {
		t.Fatalf("expected the project's 2 networks, got %d %s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/networks", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 without project_id, got %d", rec.Code)
	}
}
