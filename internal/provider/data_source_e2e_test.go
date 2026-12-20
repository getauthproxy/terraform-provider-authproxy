package provider

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// stateAttributes: the attributes of one instance in terraform.tfstate (mode "managed" or "data").
func stateAttributes(t *testing.T, dir, mode, typ, name string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "terraform.tfstate"))
	must(t, err)
	var st struct {
		Resources []struct {
			Mode      string `json:"mode"`
			Type      string `json:"type"`
			Name      string `json:"name"`
			Instances []struct {
				Attributes map[string]any `json:"attributes"`
			} `json:"instances"`
		} `json:"resources"`
	}
	must(t, json.Unmarshal(raw, &st))
	for _, r := range st.Resources {
		if r.Mode == mode && r.Type == typ && r.Name == name && len(r.Instances) == 1 {
			return r.Instances[0].Attributes
		}
	}
	t.Fatalf("no %s %s.%s in state:\n%s", mode, typ, name, raw)
	return nil
}

// dataSourceCase: a resource made by Terraform, then read back by its data source in the same configuration.
type dataSourceCase struct {
	typ      string // without authproxy_
	slug     string
	resource string // the resource block, named "r"
	// absent: attributes the data source must not have; secrets: values that must never be in the state file.
	absent  []string
	secrets []string
}

// shownAsHeld: the data source's value is the resource's, where an object may lack attributes (the dropped ones).
func shownAsHeld(res, data any) bool {
	switch d := data.(type) {
	case map[string]any:
		r, ok := res.(map[string]any)
		if !ok {
			return false
		}
		for k, v := range d {
			if _, has := r[k]; !has || !shownAsHeld(r[k], v) {
				return false
			}
		}
		return true
	case []any:
		r, ok := res.([]any)
		if !ok || len(r) != len(d) {
			return false
		}
		for i := range d {
			if !shownAsHeld(r[i], d[i]) {
				return false
			}
		}
		return true
	}
	return reflect.DeepEqual(res, data)
}

func dataBlock(typ, slug string) string {
	return fmt.Sprintf(`
data "authproxy_%s" "d" {
  slug       = %q
  depends_on = [authproxy_%s.r]
}
`, typ, slug, typ)
}

// runDataSourceCase: the data source shows exactly what the resource holds (minus what it must not have), a second
// plan reads it again with no change, a missing slug is an error naming the organization and the slug, and an
// organization the sign-in can't see is the resources' "can't find the organization" error.
func runDataSourceCase(t *testing.T, h *harness, c dataSourceCase) {
	t.Helper()
	dir := t.TempDir()
	h.apply(dir, c.resource+dataBlock(c.typ, c.slug))
	res := stateAttributes(t, dir, "managed", "authproxy_"+c.typ, "r")
	data := stateAttributes(t, dir, "data", "authproxy_"+c.typ, "d")
	for _, a := range c.absent {
		if _, ok := data[a]; ok {
			t.Errorf("data source has %s", a)
		}
	}
	for k, v := range data {
		if !shownAsHeld(res[k], v) {
			t.Errorf("%s: resource %#v, data source %#v", k, res[k], v)
		}
	}
	if len(data) < 5 {
		t.Errorf("data source attributes: %v", data)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "terraform.tfstate"))
	for _, s := range c.secrets {
		if strings.Contains(string(raw), s) {
			t.Errorf("a secret is in the state file")
		}
	}
	if code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false"); code != 0 {
		t.Fatalf("no changes expected (%d):\n%s", code, out)
	}

	// Not found: an error naming the organization and the slug, not an empty object.
	missing := t.TempDir()
	writeConfig(t, missing, fmt.Sprintf("data \"authproxy_%s\" \"d\" {\n  slug = \"tf-ds-no-such\"\n}\n", c.typ))
	code, out := h.tf(missing, "plan", "-input=false")
	if code == 0 || !strings.Contains(flat(out), fmt.Sprintf(`The organization "%s" has no`, h.org)) || !strings.Contains(flat(out), `slug "tf-ds-no-such"`) {
		t.Fatalf("want the not-found error (%d):\n%s", code, out)
	}

	// The data source's own organization wins over the provider's: one this sign-in can't see is the resources' error.
	other := t.TempDir()
	writeConfig(t, other, fmt.Sprintf("data \"authproxy_%s\" \"d\" {\n  organization = %q\n  slug = %q\n}\n", c.typ, hiddenOrgSlug, c.slug))
	if code, out := h.tf(other, "plan", "-input=false"); code == 0 || !strings.Contains(flat(out), fmt.Sprintf(`organization "%s"`, hiddenOrgSlug)) {
		t.Fatalf("want the organization error for %s (%d):\n%s", hiddenOrgSlug, code, out)
	}

	// A hidden organization: the resources' error, never "not found".
	h.hideOrg(true)
	code, out = h.tf(dir, "plan", "-input=false", "-refresh=false", "-target=data.authproxy_"+c.typ+".d")
	h.hideOrg(false)
	if code == 0 || !strings.Contains(flat(out), "can't find the organization") || strings.Contains(flat(out), "has no") {
		t.Fatalf("want the organization error (%d):\n%s", code, out)
	}
}

func TestEndToEndDataSourceSite(t *testing.T) {
	h := newHarness(t)
	slug := testSiteSlug(t, "d")
	runDataSourceCase(t, h, dataSourceCase{typ: "site", slug: slug,
		resource: strings.Replace(siteConfig(slug, "Data source", ""), `"s"`, `"r"`, 1),
		absent:   []string{"template_option", "initial_identity_providers"}})
}

func TestEndToEndDataSourceIdentityProvider(t *testing.T) {
	h := newHarness(t)
	runDataSourceCase(t, h, dataSourceCase{typ: "identity_provider", slug: "tf-ds-okta", resource: `
resource "authproxy_identity_provider" "r" {
  slug                     = "tf-ds-okta"
  name                     = "Okta"
  issuer                   = "https://acme.okta.com"
  client_id                = "0oa123"
  client_secret_wo         = "ds-client-s3cret"
  client_secret_wo_version = 1` + teBlock(teWithSecret("ds-exchange-s3cret", 1)) + `
}
`,
		absent:  []string{"client_secret_wo", "client_secret_wo_version"},
		secrets: []string{"ds-client-s3cret", "ds-exchange-s3cret"}})
	// What the walk can't see from outside: the token exchange block, without its secret and version.
	dir := t.TempDir()
	h.apply(dir, `
data "authproxy_identity_provider" "d" {
  slug = "tf-ds-okta"
}
`)
	te, _ := stateAttributes(t, dir, "data", "authproxy_identity_provider", "d")["token_exchange"].(map[string]any)
	if te["client_id"] != "0oa-exchange" || te["retain_user_tokens"] != true || len(te) != 4 {
		t.Fatalf("token_exchange: %v", te)
	}
}

func TestEndToEndDataSourceAccessPolicy(t *testing.T) {
	h := newHarness(t)
	runDataSourceCase(t, h, dataSourceCase{typ: "access_policy", slug: "tf-ds-staff", resource: `
resource "authproxy_access_policy" "r" {
  slug        = "tf-ds-staff"
  name        = "Staff"
  description = "Employees"
  rules = {
    emails  = ["alice@acme.com"]
    domains = ["acme.com"]
  }
}
`})
}

func TestEndToEndDataSourceMCPServer(t *testing.T) {
	h := newHarness(t)
	runDataSourceCase(t, h, dataSourceCase{typ: "mcp_server", slug: "tf-ds-wiki", resource: `
resource "authproxy_mcp_server" "r" {
  slug             = "tf-ds-wiki"
  name             = "Wiki"
  url              = "https://mcp.example.com/mcp"
  auth_type        = "bearer"
  token_wo         = "ds-token-s3cret"
  token_wo_version = 1
}
`,
		absent:  []string{"token_wo", "token_wo_version"},
		secrets: []string{"ds-token-s3cret"}})
}

func TestEndToEndDataSourceServiceAccount(t *testing.T) {
	h := newHarness(t)
	runDataSourceCase(t, h, dataSourceCase{typ: "service_account", slug: "tf-ds-ci", resource: `
resource "authproxy_service_account" "r" {
  slug        = "tf-ds-ci"
  name        = "CI"
  description = "Deploys"
}
`})
}

func TestEndToEndDataSourceRateLimitPolicy(t *testing.T) {
	h := newHarness(t)
	runDataSourceCase(t, h, dataSourceCase{typ: "rate_limit_policy", slug: "tf-ds-api", resource: `
resource "authproxy_rate_limit_policy" "r" {
  slug                = "tf-ds-api"
  name                = "API callers"
  requests_per_minute = 60
}
`})
}

func TestEndToEndDataSourceRegisteredClient(t *testing.T) {
	h := newHarness(t)
	runDataSourceCase(t, h, dataSourceCase{typ: "registered_client", slug: "tf-ds-cli", resource: `
resource "authproxy_registered_client" "r" {
  slug          = "tf-ds-cli"
  name          = "Acme CLI"
  client_type   = "public"
  redirect_uris = ["http://127.0.0.1/callback"]
}
`})
}

func TestEndToEndDataSourceOrganization(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	h.apply(dir, `data "authproxy_organization" "o" {}`+"\n")
	org := stateAttributes(t, dir, "data", "authproxy_organization", "o")
	if org["slug"] != h.org || org["id"] != h.org || org["role"] != "owner" || org["name"] == "" || org["organization_id"] == "" {
		t.Fatalf("organization: %v", org)
	}
	missing := t.TempDir()
	writeConfig(t, missing, fmt.Sprintf("data \"authproxy_organization\" \"o\" {\n  slug = %q\n}\n", hiddenOrgSlug))
	if code, out := h.tf(missing, "plan", "-input=false"); code == 0 || !strings.Contains(flat(out), "can't find the organization") {
		t.Fatalf("want the organization error (%d):\n%s", code, out)
	}
}

func TestEndToEndDataSourceWorkloadIdentityPresets(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	h.apply(dir, `data "authproxy_workload_identity_presets" "p" {}`+"\n")
	p := stateAttributes(t, dir, "data", "authproxy_workload_identity_presets", "p")
	presets, _ := p["presets"].([]any)
	if p["organization"] != h.org || len(presets) == 0 {
		t.Fatalf("presets: %v", p)
	}
	var gh map[string]any
	for _, x := range presets {
		if m := x.(map[string]any); m["id"] == "github-actions" {
			gh = m
		}
	}
	if gh == nil {
		t.Fatalf("no github-actions preset: %v", presets)
	}
	issuers, _ := gh["issuers"].([]any)
	fields, _ := gh["fields"].([]any)
	if len(issuers) == 0 || len(fields) == 0 || gh["label"] == "" {
		t.Fatalf("github-actions: %v", gh)
	}
	h.hideOrg(true)
	code, out := h.tf(dir, "plan", "-input=false")
	h.hideOrg(false)
	if code == 0 || !strings.Contains(flat(out), "can't find the organization") {
		t.Fatalf("want the organization error (%d):\n%s", code, out)
	}
}

// A built-in identity provider has no settings to read: a data-source message, not the import's.
func TestEndToEndDataSourceBuiltInIdentityProvider(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	writeConfig(t, dir, "data \"authproxy_identity_provider\" \"g\" {\n  slug = \"google\"\n}\n")
	code, out := h.tf(dir, "plan", "-input=false")
	if code == 0 || !strings.Contains(flat(out), `"google" is a built-in identity provider: it has no settings to read`) || strings.Contains(flat(out), "nothing to import") {
		t.Fatalf("want the built-in message (%d):\n%s", code, out)
	}
}

// An organization seen only through the operator view (ADR-070) is never read into a state file: the organization and
// every entity data source refuse it.
func TestEndToEndDataSourceRefusesTheOperatorView(t *testing.T) {
	h := newHarness(t)
	h.skipInContract("the contract org's caller is its owner")
	h.mustCall("POST", h.path("service-accounts"), map[string]any{"name": "Op", "slug": "tf-ds-op", "scopes": "mcp:use"})
	h.api.mu.Lock()
	h.api.operatorView = true
	h.api.mu.Unlock()
	for _, cfg := range []string{
		"data \"authproxy_organization\" \"o\" {}\n",
		"data \"authproxy_service_account\" \"s\" {\n  slug = \"tf-ds-op\"\n}\n",
	} {
		dir := t.TempDir()
		writeConfig(t, dir, cfg)
		code, out := h.tf(dir, "plan", "-input=false")
		if code == 0 || !strings.Contains(flat(out), "is a customer organization you can only view in the dashboard (operator access)") {
			t.Fatalf("want the operator refusal (%d):\n%s", code, out)
		}
	}
	for _, r := range h.rec.requests {
		if strings.Contains(r, "/service-accounts/tf-ds-op") {
			t.Fatalf("the entity was read: %s", r)
		}
	}
}
