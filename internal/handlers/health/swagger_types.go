package health

// Response shapes for the Swagger docs only.

// NotReadyResponse is the 503 body of GET /readyz: the error envelope with the readiness
// status in details.
type NotReadyResponse struct {
	Message string `json:"message" example:"Service is not ready"`
	Code    string `json:"code" example:"SERVICE_UNAVAILABLE"`
	Details Status `json:"details"`
}
