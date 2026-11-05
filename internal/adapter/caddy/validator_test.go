package caddy_test

import (
	"errors"
	"net"
	"testing"

	"github.com/lb/control-plane/internal/adapter/caddy"
	"github.com/lb/control-plane/internal/domain"
)

func validatorRoute(directives string) []domain.CaddyRoute {
	return []domain.CaddyRoute{{
		ID:          "route-1",
		Name:        "api",
		Domains:     []string{"api.example.com"},
		ListenPorts: []string{":80"},
		IsActive:    true,
		Pool: domain.UpstreamPool{
			SelectionPolicy: "round_robin",
			Targets:         []domain.UpstreamTarget{{Dial: "10.0.0.15:8080", Weight: 100}},
		},
		WAF: domain.WAFPolicy{EngineMode: domain.WAFModeOn, EnableCRS: true, CustomDirectives: directives},
	}}
}

// The validator runs real Caddy + Coraza provisioning, so it catches what a pod would reject.
func TestValidator_RealCaddy(t *testing.T) {
	compiler := caddy.NewCompiler(testSettings)
	v := caddy.NewValidator()

	good, err := compiler.CompileJSON(validatorRoute(`SecRule ARGS:test "@streq evil" "id:1001,phase:2,deny,status:403"`), 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Validate(good); err != nil {
		t.Fatalf("expected a valid config to pass, got %v", err)
	}

	bad, err := compiler.CompileJSON(validatorRoute(`SecRule ARGS "@nonsense x" "id:1,deny"`), 2)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Validate(bad); !errors.Is(err, domain.ErrConfigRejected) {
		t.Fatalf("expected bad SecLang to be rejected, got %v", err)
	}
}

// Validation must not start servers: the health port has to stay free afterwards.
func TestValidator_DoesNotBindPorts(t *testing.T) {
	cfg, err := caddy.NewCompiler(testSettings).CompileJSON(validatorRoute(""), 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := caddy.NewValidator().Validate(cfg); err != nil {
		t.Fatalf("validate failed: %v", err)
	}

	l, err := net.Listen("tcp", "127.0.0.1"+domain.HealthPort)
	if err != nil {
		t.Fatalf("validation left %s bound: %v", domain.HealthPort, err)
	}
	_ = l.Close()
}
