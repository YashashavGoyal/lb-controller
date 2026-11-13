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

func TestLoadOpenStackBootSource(t *testing.T) {
	for _, tc := range []struct {
		name, image, snapshot, size string
		wantErr                     bool
		wantSize                    int
	}{
		{name: "snapshot only", snapshot: "snap-1"},
		{name: "image only", image: "img-1"},
		{name: "neither", wantErr: true},
		{name: "both", image: "img-1", snapshot: "snap-1", wantErr: true},
		{name: "size set", snapshot: "snap-1", size: "40", wantSize: 40},
		{name: "size with unit", snapshot: "snap-1", size: "40GB", wantErr: true},
		{name: "size zero", snapshot: "snap-1", size: "0", wantErr: true},
		{name: "size negative", snapshot: "snap-1", size: "-5", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("DATAPLANE_TOKEN", "0123456789abcdef0123")
			t.Setenv("CLOUD_PROVIDER", "openstack")
			t.Setenv("LB_FLAVOR", "m1.small")
			t.Setenv("LB_IMAGE_ID", tc.image)
			t.Setenv("LB_VOLUME_SNAPSHOT_ID", tc.snapshot)
			t.Setenv("LB_VOLUME_SIZE", tc.size)
			cfg, err := Load()
			if tc.wantErr {
				if err == nil {
					t.Fatal("expected an error")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if cfg.Cloud.VolumeSizeGB != tc.wantSize {
				t.Fatalf("expected volume size %d, got %d", tc.wantSize, cfg.Cloud.VolumeSizeGB)
			}
		})
	}
}
