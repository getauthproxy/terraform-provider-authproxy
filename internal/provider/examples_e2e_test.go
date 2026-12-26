package provider

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/resource"
)

// examplesDir: the examples the documentation (docs/, `make docs`) is generated from.
var examplesDir = filepath.Join("..", "..", "examples")

// Every resource and data source has an example in the layout tfplugindocs reads, every resource an import example
// (by id and by identity), and there is no example for a type the provider doesn't have.
func TestEveryTypeHasAnExample(t *testing.T) {
	ctx := context.Background()
	p := New("test")().(*authproxyProvider)
	want := map[string]bool{}
	for _, f := range p.Resources(ctx) {
		m := &resource.MetadataResponse{}
		f().Metadata(ctx, resource.MetadataRequest{ProviderTypeName: "authproxy"}, m)
		want["resources/"+m.TypeName] = true
		for _, file := range []string{"resource.tf", "import.sh", "import-by-identity.tf"} {
			if _, err := os.Stat(filepath.Join(examplesDir, "resources", m.TypeName, file)); err != nil {
				t.Errorf("%s: no example %s", m.TypeName, file)
			}
		}
		checkImportAddresses(t, m.TypeName)
	}
	for _, f := range p.DataSources(ctx) {
		m := &datasource.MetadataResponse{}
		f().Metadata(ctx, datasource.MetadataRequest{ProviderTypeName: "authproxy"}, m)
		want["data-sources/"+m.TypeName] = true
		if _, err := os.Stat(filepath.Join(examplesDir, "data-sources", m.TypeName, "data-source.tf")); err != nil {
			t.Errorf("data.%s: no example data-source.tf", m.TypeName)
		}
	}
	for _, dir := range exampleDirs(t) {
		if !want[dir] {
			t.Errorf("examples/%s: no such resource or data source", dir)
		}
	}
	if _, err := os.Stat(filepath.Join(examplesDir, "provider", "provider.tf")); err != nil {
		t.Error("no examples/provider/provider.tf")
	}
}

// Each example, with the provider block of examples/provider, passes `terraform validate` against this provider: the
// attribute names, the plan-time checks a validate runs, and the references between its resources.
func TestEndToEndExamplesAreValid(t *testing.T) {
	h := newHarness(t)
	providerTF, err := os.ReadFile(filepath.Join(examplesDir, "provider", "provider.tf"))
	must(t, err)
	dirs := exampleDirs(t)
	if len(dirs) < 20 {
		t.Fatalf("only %d example directories", len(dirs))
	}
	for _, dir := range dirs {
		t.Run(dir, func(t *testing.T) {
			tmp := t.TempDir()
			must(t, os.WriteFile(filepath.Join(tmp, "provider.tf"), providerTF, 0o600))
			files, err := filepath.Glob(filepath.Join(examplesDir, dir, "*.tf"))
			must(t, err)
			for _, f := range files {
				if filepath.Base(f) == "import-by-identity.tf" && !h.importsByIdentity() {
					continue
				}
				raw, err := os.ReadFile(f)
				must(t, err)
				must(t, os.WriteFile(filepath.Join(tmp, "example_"+filepath.Base(f)), raw, 0o600))
			}
			if code, out := h.tf(tmp, "validate"); code != 0 {
				t.Errorf("terraform validate (%d):\n%s", code, out)
			}
		})
	}
}

// exampleDirs: "resources/<type>" and "data-sources/<type>", sorted.
func exampleDirs(t *testing.T) []string {
	t.Helper()
	var out []string
	for _, kind := range []string{"resources", "data-sources"} {
		entries, err := os.ReadDir(filepath.Join(examplesDir, kind))
		must(t, err)
		for _, e := range entries {
			if e.IsDir() && strings.HasPrefix(e.Name(), "authproxy_") {
				out = append(out, kind+"/"+e.Name())
			} else {
				t.Errorf("examples/%s/%s: not a type directory", kind, e.Name())
			}
		}
	}
	sort.Strings(out)
	return out
}

var (
	resourceBlockRE = regexp.MustCompile(`(?m)^resource "([a-z0-9_]+)" "([a-z0-9_]+)"`)
	importShRE      = regexp.MustCompile(`terraform import '?([a-z0-9_]+)\.([a-z0-9_]+)'?`)
	importToRE      = regexp.MustCompile(`(?m)^\s*to\s*=\s*([a-z0-9_]+)\.([a-z0-9_]+)\s*$`)
)

// checkImportAddresses: the address in import.sh and the import block's `to` (terraform validate doesn't resolve an
// import's target against the configuration) are a resource of this type that resource.tf declares.
func checkImportAddresses(t *testing.T, typeName string) {
	t.Helper()
	dir := filepath.Join(examplesDir, "resources", typeName)
	read := func(name string) string {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return ""
		}
		return string(raw)
	}
	declared := map[string]bool{}
	for _, m := range resourceBlockRE.FindAllStringSubmatch(read("resource.tf"), -1) {
		declared[m[1]+"."+m[2]] = true
	}
	for file, re := range map[string]*regexp.Regexp{"import.sh": importShRE, "import-by-identity.tf": importToRE} {
		ms := re.FindAllStringSubmatch(read(file), -1)
		if len(ms) != 1 {
			t.Errorf("%s/%s: want one import address, found %d", typeName, file, len(ms))
			continue
		}
		if addr := ms[0][1] + "." + ms[0][2]; ms[0][1] != typeName || !declared[addr] {
			t.Errorf("%s/%s: imports %s, which resource.tf doesn't declare as a %s", typeName, file, addr, typeName)
		}
	}
}
