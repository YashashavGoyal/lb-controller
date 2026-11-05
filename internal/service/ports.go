package service

import "github.com/lb/control-plane/internal/domain"

// ConfigCompiler turns the active routes into a data-plane config document.
type ConfigCompiler interface {
	CompileJSON(routes []domain.CaddyRoute, revision int64) ([]byte, error)
}

// ConfigValidator checks a compiled config the way a data-plane pod would load it.
type ConfigValidator interface {
	Validate(cfgJSON []byte) error
}

// RevisionSource exposes the newest published config revision.
type RevisionSource interface {
	CurrentRevision() *domain.ConfigRevision
}
