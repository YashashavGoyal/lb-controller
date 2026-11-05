package service

import (
	"context"

	"github.com/lb/control-plane/internal/domain"
)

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
	// CurrentRevision is the newest revision held in memory.
	CurrentRevision() *domain.ConfigRevision
	// LatestRevision also picks up revisions other controller instances published,
	// and never returns one older than atLeast if the database has it.
	LatestRevision(ctx context.Context, atLeast int64) (*domain.ConfigRevision, error)
}
