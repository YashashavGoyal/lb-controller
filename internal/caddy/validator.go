package caddy

import (
	"encoding/json"
	"errors"
	"fmt"
	"sync"

	caddyv2 "github.com/caddyserver/caddy/v2"
	_ "github.com/caddyserver/caddy/v2/modules/standard" // same modules the data-plane pods run
	_ "github.com/corazawaf/coraza-caddy/v2"
)

// ErrConfigRejected wraps every reason Caddy would refuse to load a config.
var ErrConfigRejected = errors.New("data plane rejected the configuration")

// Validator checks a compiled config with Caddy's own provisioning, using the same Caddy and
// Coraza versions as the data-plane image. It never starts servers, binds ports or fetches config.
//
// Pods must never receive a config that fails to load: Caddy keeps the old config but stops
// polling for good after a failed dynamic load, so every config is validated before publishing.
type Validator struct {
	mu sync.Mutex // Caddy provisioning touches process-wide state
}

func NewValidator() *Validator {
	return &Validator{}
}

func (v *Validator) Validate(cfgJSON []byte) error {
	var cfg caddyv2.Config
	if err := json.Unmarshal(cfgJSON, &cfg); err != nil {
		return fmt.Errorf("%w: compiled config is not valid JSON: %v", ErrConfigRejected, err)
	}

	v.mu.Lock()
	defer v.mu.Unlock()
	if err := caddyv2.Validate(&cfg); err != nil {
		return fmt.Errorf("%w: %v", ErrConfigRejected, err)
	}
	return nil
}
