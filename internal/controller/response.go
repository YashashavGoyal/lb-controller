package controller

import (
	"encoding/json"
	"net/http"
)

// ProblemDetails implements RFC 7807 standard error payload.
type ProblemDetails struct {
	Type     string         `json:"type,omitempty"`
	Title    string         `json:"title"`
	Status   int            `json:"status"`
	Detail   string         `json:"detail,omitempty"`
	Instance string         `json:"instance,omitempty"`
	Errors   map[string]any `json:"errors,omitempty"`
}

func JSON(w http.ResponseWriter, statusCode int, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(statusCode)
	if data != nil {
		_ = json.NewEncoder(w).Encode(data)
	}
}

func ErrorJSON(w http.ResponseWriter, r *http.Request, statusCode int, title, detail string, extraErrors map[string]any) {
	w.Header().Set("Content-Type", "application/problem+json; charset=utf-8")
	w.WriteHeader(statusCode)
	prob := ProblemDetails{
		Title:    title,
		Status:   statusCode,
		Detail:   detail,
		Instance: r.URL.Path,
		Errors:   extraErrors,
	}
	_ = json.NewEncoder(w).Encode(prob)
}
