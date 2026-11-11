package middleware_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/lb/control-plane/internal/http/response"
	"github.com/lb/control-plane/internal/middleware"
)

// serve runs h behind Recovery and returns the recorder and whatever panic escaped.
func serve(h http.HandlerFunc) (rec *httptest.ResponseRecorder, escaped any) {
	rec = httptest.NewRecorder()
	defer func() { escaped = recover() }()
	middleware.Recovery(h).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/x", nil))
	return rec, nil
}

func TestRecovery_PanicBeforeResponseIs500(t *testing.T) {
	rec, escaped := serve(func(http.ResponseWriter, *http.Request) { panic("boom") })
	if escaped != nil {
		t.Fatalf("panic escaped: %v", escaped)
	}
	var body response.ErrorBody
	if rec.Code != http.StatusInternalServerError || json.Unmarshal(rec.Body.Bytes(), &body) != nil || body.Code != "INTERNAL_ERROR" {
		t.Fatalf("expected a 500 error envelope, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestRecovery_PanicAfterResponseStartedAborts(t *testing.T) {
	rec, escaped := serve(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"partial":`))
		panic("boom")
	})
	if escaped != http.ErrAbortHandler {
		t.Fatalf("expected the connection to be aborted, got %v", escaped)
	}
	if rec.Body.String() != `{"partial":` {
		t.Fatalf("nothing may be appended to a started response, got %q", rec.Body.String())
	}
}

func TestRecovery_ErrAbortHandlerPassesThrough(t *testing.T) {
	rec, escaped := serve(func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) })
	if escaped != http.ErrAbortHandler || rec.Body.Len() != 0 {
		t.Fatalf("expected ErrAbortHandler to pass through untouched, got %v %q", escaped, rec.Body.String())
	}
}
