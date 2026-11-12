package lbs

// Response shapes for the Swagger docs only. Handlers write these bodies through response.WriteOK.

// LBListResponse is the body of GET /api/v1/lbs.
type LBListResponse struct {
	Success bool           `json:"success" example:"true"`
	Message string         `json:"message" example:"Load balancers fetched"`
	Data    []LoadBalancer `json:"data"`
	Meta    ListMeta       `json:"meta"`
}
