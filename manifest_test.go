package main

import (
	"path"
	"strings"
	"testing"

	"github.com/Silo-Server/silo-plugin-sdk/pkg/pluginsdk/manifest"
)

// TestManifestValid runs the SDK's validator over the embedded manifest.
func TestManifestValid(t *testing.T) {
	m, err := manifest.LoadWithChecksum(manifestJSON, "0.0.0-test")
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if err := manifest.Validate(m); err != nil {
		t.Fatalf("validate: %v", err)
	}
}

// TestRoutePathsCanonical mirrors Silo's install-time rule (silo-server
// #6108): a route must be a clean path, with no trailing slash, and a
// wildcard must sit on a clean, non-root base. Silo refuses the whole
// manifest otherwise, and its proxy 404s any request to such a path.
func TestRoutePathsCanonical(t *testing.T) {
	m, err := manifest.LoadWithChecksum(manifestJSON, "0.0.0-test")
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	clean := func(p string) bool { return p != "" && p[0] == '/' && path.Clean(p) == p }
	for _, r := range m.GetHttpRoutes() {
		p := r.GetPath()
		ok := clean(p)
		if base, wild := strings.CutSuffix(p, "/*"); wild {
			ok = base != "/" && clean(base)
		}
		if !ok {
			t.Errorf("route %q is not a canonical path", p)
		}
	}
}
