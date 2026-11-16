package lbs_test

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/lb/control-plane/src/modules/lbs"
)

func TestUserData(t *testing.T) {
	if _, err := lbs.UserDataFunc(lbs.NodeParams{ControllerURL: "http://10.0.0.5:8080/api"}); err == nil {
		t.Fatal("expected a controller URL with a path to be rejected")
	}
	if _, err := lbs.UserDataFunc(lbs.NodeParams{ControllerURL: "http://10.0.0.5:8080", Token: "abc$123"}); err == nil {
		t.Fatal("expected a token lb-node would reject to be rejected")
	}
	render, err := lbs.UserDataFunc(lbs.NodeParams{ControllerURL: "http://10.0.0.5:8080", Token: "secret-token-0123456789", PollInterval: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	out, err := render("lb-0123456789ab")
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	for _, want := range []string{"#!/bin/bash\n", "CONTROLLER_URL=http://10.0.0.5:8080\n", "LB_ID=lb-0123456789ab\n", "DATAPLANE_POLL_INTERVAL=5s\n", "systemctl restart lb-node.service", "rebuild the snapshot"} {
		if !strings.Contains(s, want) {
			t.Fatalf("user data lacks %q:\n%s", want, s)
		}
	}
	if path := os.Getenv("USERDATA_OUT"); path != "" {
		_ = os.WriteFile(path, out, 0o600)
	}
}
