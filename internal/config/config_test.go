package config

import "testing"

func TestCheckControllerURL(t *testing.T) {
	for _, ok := range []string{"http://203.0.113.10:8080", "https://lb.example.com", "http://localhost:8080"} {
		if err := checkControllerURL(ok); err != nil {
			t.Errorf("%q: unexpected error %v", ok, err)
		}
	}
	for _, bad := range []string{
		"", "203.0.113.10:8080", "ftp://host", "http://", "http://host:8080/api/v1/dataplane/config",
		"http://host/", "http://host?x=1", "http://user:pw@host",
	} {
		if err := checkControllerURL(bad); err == nil {
			t.Errorf("%q: expected an error", bad)
		}
	}
}

// The replaced settings must stop the controller, not be silently ignored.
func TestLoadRejectsOldURLSettings(t *testing.T) {
	for _, old := range []string{"DATAPLANE_CONFIG_URL", "LB_NODE_CONTROLLER_URL"} {
		t.Run(old, func(t *testing.T) {
			t.Setenv("DATAPLANE_TOKEN", "0123456789abcdef0123")
			t.Setenv("CLOUD_PROVIDER", "fake")
			t.Setenv(old, "http://host:8080")
			if _, err := Load(); err == nil {
				t.Fatalf("expected Load to reject %s", old)
			}
		})
	}
}
