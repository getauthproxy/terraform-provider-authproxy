package main

import (
	"os/exec"
	"path/filepath"
	"testing"
)

// `-version` prints the version stamped at build time (-X main.version) and exits: the release checks run it on the
// built binary, since a renamed variable would make -X a silent no-op.
func TestVersionFlag(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the binary: -short")
	}
	for _, tc := range []struct{ ldflags, want string }{
		{"", "dev\n"},
		{"-X main.version=1.2.3-rc.1", "1.2.3-rc.1\n"},
	} {
		bin := filepath.Join(t.TempDir(), "provider")
		build := exec.Command("go", "build", "-ldflags", tc.ldflags, "-o", bin, ".")
		if out, err := build.CombinedOutput(); err != nil {
			t.Fatalf("go build: %v\n%s", err, out)
		}
		out, err := exec.Command(bin, "-version").Output()
		if err != nil {
			t.Fatalf("%q -version: %v", tc.ldflags, err)
		}
		if string(out) != tc.want {
			t.Errorf("%q -version = %q, want %q", tc.ldflags, out, tc.want)
		}
	}
}
