package controller

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"

	"github.com/lb/control-plane/internal/domain"
)

const maxBodyBytes = 1 << 20

// decodeJSON reads a JSON body of at most 1 MiB into dst. On failure it writes the error
// response and returns false.
func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	if err := json.NewDecoder(r.Body).Decode(dst); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			ErrorJSON(w, r, http.StatusRequestEntityTooLarge, "Request Too Large", "Request body must be at most 1 MiB", nil)
			return false
		}
		ErrorJSON(w, r, http.StatusBadRequest, "Malformed JSON", err.Error(), nil)
		return false
	}
	return true
}

// writeServiceError maps service errors to HTTP status codes. Unknown errors are
// logged in full but only reported generically, so database details do not leak.
func writeServiceError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, domain.ErrNotFound):
		ErrorJSON(w, r, http.StatusNotFound, "Not Found", "Route not found", nil)
	case errors.Is(err, domain.ErrInvalidInput):
		ErrorJSON(w, r, http.StatusUnprocessableEntity, "Validation Error", err.Error(), nil)
	case errors.Is(err, domain.ErrConflict):
		ErrorJSON(w, r, http.StatusConflict, "Conflict", err.Error(), nil)
	case errors.Is(err, domain.ErrConfigRejected):
		ErrorJSON(w, r, http.StatusUnprocessableEntity, "Caddy Rejected Configuration", err.Error(), nil)
	case errors.Is(err, domain.ErrProviderFailure):
		ErrorJSON(w, r, http.StatusBadGateway, "Caddy Unavailable", err.Error(), nil)
	default:
		slog.Error("Request failed", "path", r.URL.Path, "error", err)
		ErrorJSON(w, r, http.StatusInternalServerError, "Internal Server Error", "The request could not be completed. See server logs for details.", nil)
	}
}
