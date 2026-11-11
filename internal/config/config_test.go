package config

import (
	"net/netip"
	"testing"
)

func TestTrustedProxies(t *testing.T) {
	t.Setenv("DATAPLANE_TOKEN", "x")

	t.Setenv("TRUSTED_PROXIES", "10.0.0.0/24, 192.168.1.7 ,::1")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	want := []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/24"),
		netip.MustParsePrefix("192.168.1.7/32"),
		netip.MustParsePrefix("::1/128"),
	}
	if len(cfg.Server.TrustedProxies) != len(want) {
		t.Fatalf("got %v, want %v", cfg.Server.TrustedProxies, want)
	}
	for i := range want {
		if cfg.Server.TrustedProxies[i] != want[i] {
			t.Fatalf("got %v, want %v", cfg.Server.TrustedProxies, want)
		}
	}

	t.Setenv("TRUSTED_PROXIES", "gateway.internal")
	if _, err := Load(); err == nil {
		t.Fatal("expected an error for a hostname in TRUSTED_PROXIES")
	}
}
