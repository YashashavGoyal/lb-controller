// Package apperror is the error type services return. The HTTP layer maps it to a status
// code and the {message, code, details} error envelope, so handlers never decide statuses.
package apperror

import (
	"errors"
	"net/http"
)

// Error codes shared across modules. Modules may define their own in errors.go.
const (
	CodeBadRequest      = "BAD_REQUEST"
	CodeMalformedJSON   = "MALFORMED_JSON"
	CodePayloadTooLarge = "PAYLOAD_TOO_LARGE"
	CodeValidation      = "VALIDATION_ERROR"
	CodeNotFound        = "NOT_FOUND"
	CodeConflict        = "CONFLICT"
	CodeUnauthorized    = "UNAUTHORIZED"
	CodeRateLimited     = "RATE_LIMITED"
	CodeUnavailable     = "SERVICE_UNAVAILABLE"
	CodeInternal        = "INTERNAL_ERROR"
)

// AppError is an error with the HTTP status, client-facing message and machine-readable code
// it should be reported with. Err keeps the underlying cause for logs and errors.Is.
type AppError struct {
	Status  int
	Message string
	Code    string
	Details any
	Err     error
}

func (e *AppError) Error() string {
	if e.Err != nil && e.Err.Error() != e.Message {
		return e.Message + ": " + e.Err.Error()
	}
	return e.Message
}

func (e *AppError) Unwrap() error { return e.Err }

// New returns an AppError with no details.
func New(status int, message, code string) *AppError {
	return &AppError{Status: status, Message: message, Code: code}
}

// WithDetails returns an AppError carrying extra structured details for the client.
func WithDetails(status int, message, code string, details any) *AppError {
	return &AppError{Status: status, Message: message, Code: code, Details: details}
}

// Wrap returns an AppError whose message is err's text, keeping err as the cause.
func Wrap(err error, status int, code string) *AppError {
	return &AppError{Status: status, Message: err.Error(), Code: code, Err: err}
}

// Validation reports invalid input that passed JSON decoding (422).
func Validation(message string) *AppError {
	return New(http.StatusUnprocessableEntity, message, CodeValidation)
}

// NotFound reports a missing resource (404).
func NotFound(message string) *AppError {
	return New(http.StatusNotFound, message, CodeNotFound)
}

// Conflict reports a clash with an existing resource (409).
func Conflict(message string) *AppError {
	return New(http.StatusConflict, message, CodeConflict)
}

// As returns err as an *AppError if it is or wraps one.
func As(err error) (*AppError, bool) {
	var ae *AppError
	if errors.As(err, &ae) {
		return ae, true
	}
	return nil, false
}

// HasCode reports whether err is an AppError with the given code.
func HasCode(err error, code string) bool {
	ae, ok := As(err)
	return ok && ae.Code == code
}
