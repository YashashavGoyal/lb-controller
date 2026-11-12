package cloud

import (
	"errors"
	"net/http"

	"github.com/lb/control-plane/internal/apperror"
)

// CodeCloudError is the error code for an OpenStack call that failed on OpenStack's side.
const CodeCloudError = "CLOUD_ERROR"

// AppError maps a provider error for the client, the same way in every module:
//   - ErrInvalidRegion and *UserError are the tenant's to fix: 422 with the reason.
//   - Anything else is OpenStack failing: 502 with failMsg; the cause is kept for the logs.
//
// It returns nil for nil.
func AppError(err error, failMsg string) error {
	if err == nil {
		return nil
	}
	var ue *UserError
	switch {
	case errors.Is(err, ErrInvalidRegion):
		return apperror.Validation("invalid input data: region_id is not served by this controller")
	case errors.As(err, &ue):
		return apperror.Validation("invalid input data: " + ue.Msg)
	}
	return &apperror.AppError{Status: http.StatusBadGateway, Message: failMsg, Code: CodeCloudError, Err: err}
}
