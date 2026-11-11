package response_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/lb/control-plane/internal/apperror"
	"github.com/lb/control-plane/internal/http/response"
)

func TestWriteOK_Envelope(t *testing.T) {
	rec := httptest.NewRecorder()
	response.WriteOK(rec, "Routes fetched", []string{"a"}, map[string]int{"count": 1})

	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["success"] != true || body["message"] != "Routes fetched" || body["data"] == nil || body["meta"] == nil {
		t.Fatalf("unexpected envelope: %s", rec.Body.String())
	}
}

func TestWriteAppMappedError(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/x", nil)

	cases := []struct {
		name     string
		err      error
		status   int
		code     string
		contains string
	}{
		{"app error", apperror.Conflict("taken"), http.StatusConflict, apperror.CodeConflict, "taken"},
		{"wrapped app error", errors.Join(errors.New("ctx"), apperror.NotFound("Route not found")), http.StatusNotFound, apperror.CodeNotFound, "Route not found"},
		{"unknown error hides details", errors.New("pq: password authentication failed"), http.StatusInternalServerError, apperror.CodeInternal, "See server logs"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			response.WriteAppMappedError(rec, req, "test", tc.err)

			var body response.ErrorBody
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if rec.Code != tc.status || body.Code != tc.code || !strings.Contains(body.Message, tc.contains) {
				t.Fatalf("got %d %+v", rec.Code, body)
			}
			if strings.Contains(rec.Body.String(), "password") {
				t.Fatalf("internal error text leaked: %s", rec.Body.String())
			}
		})
	}
}

func TestDecodeJSON(t *testing.T) {
	var dst map[string]any

	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{bad`))
	err := response.DecodeJSON(httptest.NewRecorder(), req, &dst)
	if ae, ok := apperror.As(err); !ok || ae.Status != http.StatusBadRequest {
		t.Fatalf("expected 400 for malformed JSON, got %v", err)
	}

	big := `{"x":"` + strings.Repeat("a", 2<<20) + `"}`
	req = httptest.NewRequest(http.MethodPost, "/", strings.NewReader(big))
	err = response.DecodeJSON(httptest.NewRecorder(), req, &dst)
	if ae, ok := apperror.As(err); !ok || ae.Status != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for an oversized body, got %v", err)
	}
}

func TestJSON_UnencodableValueIs500(t *testing.T) {
	rec := httptest.NewRecorder()
	response.WriteOK(rec, "Config preview fetched", json.RawMessage(`{"cut":`), nil)

	var body response.ErrorBody
	if rec.Code != http.StatusInternalServerError || json.Unmarshal(rec.Body.Bytes(), &body) != nil || body.Code != apperror.CodeInternal {
		t.Fatalf("expected a 500 error envelope, got %d %q", rec.Code, rec.Body.String())
	}
}
