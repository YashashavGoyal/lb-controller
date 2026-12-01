package caddy

import (
	"strings"
	"testing"
)

func TestExpandPathsCoversPrefixItself(t *testing.T) {
	got := expandPaths([]string{"/api/*", "/login", "*.png", "/a/*/b/*", "/api", "//*", "/*"})
	want := []string{"/api/*", "/api", "/login", "*.png", "/a/*/b/*", "//*", "/*"} // //* must not add /
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("expandPaths = %v, want %v", got, want)
	}
	if expandPaths(nil) != nil {
		t.Fatal("no paths must stay nil so the matcher is omitted")
	}
}
