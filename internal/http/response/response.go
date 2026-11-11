// Package response writes the API's JSON envelopes.
//
//	success: {"success": true, "message": "...", "data": {}, "meta": {}}
//	error:   {"message": "...", "code": "...", "details": {}}
package response

import (
	"encoding/json"
	"errors"
	"net/http"

	chimw "github.com/go-chi/chi/v5/middleware"
	"github.com/sirupsen/logrus"

	"github.com/lb/control-plane/internal/apperror"
)

const maxBodyBytes = 1 << 20

// SuccessBody is the envelope for every successful JSON response.
type SuccessBody struct {
	Success bool   `json:"success"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
	Meta    any    `json:"meta,omitempty"`
}

// ErrorBody is the envelope for every error response.
type ErrorBody struct {
	Message string `json:"message"`
	Code    string `json:"code"`
	Details any    `json:"details,omitempty"`
}

// JSON writes v as JSON with the given status, without an envelope. Use it only for
// payloads consumed by machines that expect a fixed shape.
//
// v is encoded before the status is sent, so a value that cannot be encoded (e.g. an invalid
// json.RawMessage) becomes a logged 500 instead of a success status with a cut-off body.
func JSON(w http.ResponseWriter, status int, v any) {
	var body []byte
	if v != nil {
		var err error
		if body, err = json.Marshal(v); err != nil {
			logrus.WithError(err).Error("Could not encode JSON response")
			status = http.StatusInternalServerError
			body, _ = json.Marshal(ErrorBody{
				Message: "The response could not be encoded. See server logs for details.",
				Code:    apperror.CodeInternal,
			})
		}
		body = append(body, '\n')
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

// Write writes a success envelope with the given status.
func Write(w http.ResponseWriter, status int, message string, data, meta any) {
	JSON(w, status, SuccessBody{Success: true, Message: message, Data: data, Meta: meta})
}

// WriteOK writes a 200 success envelope.
func WriteOK(w http.ResponseWriter, message string, data, meta any) {
	Write(w, http.StatusOK, message, data, meta)
}

// WriteCreated writes a 201 success envelope.
func WriteCreated(w http.ResponseWriter, message string, data any) {
	Write(w, http.StatusCreated, message, data, nil)
}

// WriteError writes an error envelope.
func WriteError(w http.ResponseWriter, status int, message, code string, details any) {
	JSON(w, status, ErrorBody{Message: message, Code: code, Details: details})
}

// WriteAppMappedError reports err to the client. An *apperror.AppError is written with its
// own status and message; anything else is logged in full and reported as a generic 500, so
// database and infrastructure details never leak.
func WriteAppMappedError(w http.ResponseWriter, r *http.Request, module string, err error) {
	if ae, ok := apperror.As(err); ok {
		if ae.Status >= http.StatusInternalServerError {
			logFailure(r, module, err)
		}
		WriteError(w, ae.Status, ae.Message, ae.Code, ae.Details)
		return
	}
	logFailure(r, module, err)
	WriteError(w, http.StatusInternalServerError,
		"The request could not be completed. See server logs for details.", apperror.CodeInternal, nil)
}

func logFailure(r *http.Request, module string, err error) {
	logrus.WithFields(logrus.Fields{
		"module":     module,
		"method":     r.Method,
		"path":       r.URL.Path,
		"request_id": chimw.GetReqID(r.Context()),
	}).WithError(err).Error("Request failed")
}

// DecodeJSON reads a JSON body of at most 1 MiB into dst. It returns an *apperror.AppError
// (400 or 413) when the body cannot be decoded.
func DecodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	if err := json.NewDecoder(r.Body).Decode(dst); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return apperror.New(http.StatusRequestEntityTooLarge, "Request body must be at most 1 MiB", apperror.CodePayloadTooLarge)
		}
		return apperror.New(http.StatusBadRequest, "Malformed JSON: "+err.Error(), apperror.CodeMalformedJSON)
	}
	return nil
}
