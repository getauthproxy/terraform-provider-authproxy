package provider

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A read that finds nothing must still answer with the resource's identity: Terraform 1.11 and OpenTofu 1.11 keep none, and
// refuse the plan otherwise. A newer one hides it, so no resource may skip removeGone.
func TestEveryReadRemovesThroughRemoveGone(t *testing.T) {
	files, err := filepath.Glob("*.go")
	must(t, err)
	for _, f := range files {
		raw, err := os.ReadFile(f)
		must(t, err)
		if f != "entity.go" && !strings.HasSuffix(f, "_test.go") && strings.Contains(string(raw), "RemoveResource(") {
			t.Errorf("%s calls RemoveResource: use removeGone", f)
		}
	}
}
