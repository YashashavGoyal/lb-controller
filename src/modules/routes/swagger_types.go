package routes

import "encoding/json"

// Response shapes for the Swagger docs only. Handlers write these bodies through
// response.WriteOK; handler_test.go checks the real bodies still match them.

// RouteListResponse is the body of GET /api/v1/lbs/{lb_id}/routes.
type RouteListResponse struct {
	Success bool         `json:"success" example:"true"`
	Message string       `json:"message" example:"Routes fetched"`
	Data    []CaddyRoute `json:"data"`
	Meta    ListMeta     `json:"meta"`
}

// RevisionListResponse is the body of GET /api/v1/lbs/{lb_id}/revisions.
type RevisionListResponse struct {
	Success bool             `json:"success" example:"true"`
	Message string           `json:"message" example:"Revisions fetched"`
	Data    []ConfigRevision `json:"data"`
	Meta    ListMeta         `json:"meta"`
}

// PreviewResponse is the body of GET /api/v1/lbs/{lb_id}/preview. Data is the compiled Caddy
// JSON config of the newest published revision.
type PreviewResponse struct {
	Success bool            `json:"success" example:"true"`
	Message string          `json:"message" example:"Config preview fetched"`
	Data    json.RawMessage `json:"data" swaggertype:"object"`
}
