package routes_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/lb/control-plane/internal/apperror"
	"github.com/lb/control-plane/internal/http/response"
	"github.com/lb/control-plane/internal/tenant"
	"github.com/lb/control-plane/src/modules/routes"
)

// stubRouteService records the load balancer and ID it was called with and returns canned results.
type stubRouteService struct {
	gotLB string
	gotID string
}

func (s *stubRouteService) CreateRoute(_ context.Context, lbID string, req routes.CreateRouteRequest) (*routes.CaddyRoute, error) {
	s.gotLB = lbID
	if req.Name == "" {
		return nil, apperror.Validation("invalid input data: route name cannot be empty")
	}
	return &routes.CaddyRoute{ID: "route-1", Name: req.Name}, nil
}

func (s *stubRouteService) UpdateRoute(_ context.Context, lbID, id string, _ routes.CreateRouteRequest) (*routes.CaddyRoute, error) {
	s.gotLB, s.gotID = lbID, id
	return &routes.CaddyRoute{ID: id}, nil
}

func (s *stubRouteService) PatchRoute(_ context.Context, lbID, id string, _ routes.PatchRouteRequest) (*routes.CaddyRoute, error) {
	s.gotLB, s.gotID = lbID, id
	return &routes.CaddyRoute{ID: id}, nil
}

func (s *stubRouteService) GetRoute(_ context.Context, lbID, id string) (*routes.CaddyRoute, error) {
	s.gotLB, s.gotID = lbID, id
	if id == "missing" {
		return nil, routes.ErrRouteNotFound
	}
	return &routes.CaddyRoute{ID: id}, nil
}

func (s *stubRouteService) ListRoutes(_ context.Context, lbID string) ([]routes.CaddyRoute, error) {
	s.gotLB = lbID
	return []routes.CaddyRoute{{ID: "a"}, {ID: "b"}}, nil
}

func (s *stubRouteService) DeleteRoute(_ context.Context, lbID, id string) error {
	s.gotLB, s.gotID = lbID, id
	return nil
}

func (s *stubRouteService) PreviewCaddyConfig(_ context.Context, lbID string) ([]byte, error) {
	s.gotLB = lbID
	return []byte(`{"preview":true}`), nil
}

func (s *stubRouteService) ListRevisions(_ context.Context, lbID string, _ int) ([]routes.ConfigRevision, error) {
	s.gotLB = lbID
	return nil, nil
}

// newRouter mounts the routes under /api/v1/lbs/{lb_id} with a stand-in for the ownership
// check, which stores the path's load balancer the way lbs.Handler.RequireLB does.
func newRouter(svc routes.RouteService) http.Handler {
	r := chi.NewRouter()
	r.Route("/api/v1/lbs/{lb_id}", func(r chi.Router) {
		r.Use(func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				next.ServeHTTP(w, req.WithContext(tenant.WithLB(req.Context(), chi.URLParam(req, "lb_id"))))
			})
		})
		routes.MountRoutes(r, routes.RouteDeps{Handler: routes.NewHandler(svc)})
	})
	return r
}

func TestRouteEndpoints(t *testing.T) {
	svc := &stubRouteService{}
	h := newRouter(svc)

	cases := []struct {
		method, path, body string
		want               int
		wantID             string
		wantMessage        string // success message or error code
	}{
		{http.MethodGet, "/api/v1/routes", "", http.StatusOK, "", "Routes fetched"},
		{http.MethodPost, "/api/v1/routes", `{"name":"api"}`, http.StatusCreated, "", "Route created"},
		{http.MethodPost, "/api/v1/routes", `{"name":""}`, http.StatusUnprocessableEntity, "", apperror.CodeValidation},
		{http.MethodPost, "/api/v1/routes", `{bad json`, http.StatusBadRequest, "", apperror.CodeMalformedJSON},
		{http.MethodGet, "/api/v1/routes/route-9", "", http.StatusOK, "route-9", "Route fetched"},
		{http.MethodGet, "/api/v1/routes/missing", "", http.StatusNotFound, "missing", apperror.CodeNotFound},
		{http.MethodPut, "/api/v1/routes/route-2", `{}`, http.StatusOK, "route-2", "Route updated"},
		{http.MethodPatch, "/api/v1/routes/route-3", `{}`, http.StatusOK, "route-3", "Route updated"},
		{http.MethodDelete, "/api/v1/routes/route-4", "", http.StatusOK, "route-4", "Route deleted"},
		{http.MethodGet, "/api/v1/preview", "", http.StatusOK, "", "Config preview fetched"},
		{http.MethodGet, "/api/v1/revisions", "", http.StatusOK, "", "Revisions fetched"},
	}

	for _, tc := range cases {
		tc.path = strings.Replace(tc.path, "/api/v1/", "/api/v1/lbs/lb-7/", 1)
		svc.gotID, svc.gotLB = "", ""
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != tc.want {
			t.Errorf("%s %s: expected %d, got %d (%s)", tc.method, tc.path, tc.want, rec.Code, rec.Body.String())
		}
		if svc.gotID != tc.wantID {
			t.Errorf("%s %s: expected id %q, got %q", tc.method, tc.path, tc.wantID, svc.gotID)
		}
		if rec.Code != http.StatusBadRequest && svc.gotLB != "lb-7" {
			t.Errorf("%s %s: expected the service to get load balancer lb-7, got %q", tc.method, tc.path, svc.gotLB)
		}

		if rec.Code < 400 {
			var body response.SuccessBody
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || !body.Success || body.Message != tc.wantMessage {
				t.Errorf("%s %s: expected success envelope %q, got %s", tc.method, tc.path, tc.wantMessage, rec.Body.String())
			}
		} else {
			var body response.ErrorBody
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body.Code != tc.wantMessage || body.Message == "" {
				t.Errorf("%s %s: expected error code %q, got %s", tc.method, tc.path, tc.wantMessage, rec.Body.String())
			}
		}
	}
}

func TestListRoutes_DataAndMeta(t *testing.T) {
	rec := httptest.NewRecorder()
	newRouter(&stubRouteService{}).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/lbs/lb-1/routes", nil))

	var body struct {
		Data []routes.CaddyRoute `json:"data"`
		Meta routes.ListMeta     `json:"meta"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Data) != 2 || body.Meta.Count != 2 {
		t.Fatalf("expected 2 routes with count 2, got %s", rec.Body.String())
	}
}

func TestPreview_ConfigIsData(t *testing.T) {
	rec := httptest.NewRecorder()
	newRouter(&stubRouteService{}).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/lbs/lb-1/preview", nil))

	var body struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body.Data["preview"] != true {
		t.Fatalf("expected the compiled config as data, got %s", rec.Body.String())
	}
}

// TestSwaggerTypesMatchResponses keeps swagger_types.go honest: each real body must decode
// into its documented type with no unknown fields, and carry the documented message.
func TestSwaggerTypesMatchResponses(t *testing.T) {
	cases := []struct {
		path string
		into any
	}{
		{"/api/v1/lbs/lb-1/routes", &routes.RouteListResponse{}},
		{"/api/v1/lbs/lb-1/revisions", &routes.RevisionListResponse{}},
		{"/api/v1/lbs/lb-1/preview", &routes.PreviewResponse{}},
	}
	want := map[string]string{
		"/api/v1/lbs/lb-1/routes":    "Routes fetched",
		"/api/v1/lbs/lb-1/revisions": "Revisions fetched",
		"/api/v1/lbs/lb-1/preview":   "Config preview fetched",
	}
	for _, tc := range cases {
		rec := httptest.NewRecorder()
		newRouter(&stubRouteService{}).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, tc.path, nil))

		dec := json.NewDecoder(strings.NewReader(rec.Body.String()))
		dec.DisallowUnknownFields()
		if err := dec.Decode(tc.into); err != nil {
			t.Fatalf("%s: body does not match its swagger type: %v (%s)", tc.path, err, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), `"message":"`+want[tc.path]+`"`) {
			t.Fatalf("%s: expected message %q, got %s", tc.path, want[tc.path], rec.Body.String())
		}
	}
}
