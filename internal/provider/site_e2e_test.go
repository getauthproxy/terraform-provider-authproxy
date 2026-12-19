package provider

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// mark / sentSince: the requests the provider sent after a point ("METHOD path?query"), without bodies.
func (h *harness) mark() int {
	h.rec.mu.Lock()
	defer h.rec.mu.Unlock()
	return len(h.rec.requests)
}

func (h *harness) sentSince(i int) []string {
	h.rec.mu.Lock()
	defer h.rec.mu.Unlock()
	var out []string
	for _, r := range h.rec.requests[i:] {
		out = append(out, strings.SplitN(r, " {", 2)[0])
	}
	return out
}

// writesSince: the site writes (not GETs) sent after a point, as "METHOD <segment>" relative to the site.
func (h *harness) writesSince(i int, slug string) []string {
	var out []string
	prefix := h.path("sites/" + slug)
	for _, r := range h.sentSince(i) {
		method, p, _ := strings.Cut(r, " ")
		if method == http.MethodGet || !strings.HasPrefix(p, prefix) {
			continue
		}
		p = strings.SplitN(strings.TrimPrefix(strings.TrimPrefix(p, prefix), "/"), "?", 2)[0]
		out = append(out, method+" "+p)
	}
	return out
}

func siteConfig(slug, name, extra string) string {
	return fmt.Sprintf(`
resource "authproxy_site" "s" {
  slug        = %q
  name        = %q
  backend_url = "https://backend.example.com"%s
}
`, slug, name, extra)
}

func testSiteSlug(t *testing.T, suffix string) string {
	slug := siteSlug(t.Name())
	if len(slug) > 50 {
		slug = strings.TrimRight(slug[:50], "-")
	}
	return slug + "-" + suffix
}

func TestEndToEndSiteLifecycle(t *testing.T) {
	h := newHarness(t)
	slug := testSiteSlug(t, "s")
	dir := t.TempDir()
	m := h.mark()
	h.apply(dir, siteConfig(slug, "Admin panel", ""))
	if got := h.writesSince(m, slug); len(got) != 0 {
		t.Fatalf("a site with the defaults needs no write after the create: %v", got)
	}
	if _, b := h.lastRequest("POST"); b["name"] != "Admin panel" || b["backendUrl"] != "https://backend.example.com" ||
		b["siteType"] != "web" || fmt.Sprint(b["allowedProviders"]) != "[github google]" && fmt.Sprint(b["allowedProviders"]) != "[google github]" {
		t.Fatalf("create: %v", b)
	}
	view := h.siteView(slug)
	if view["name"] != "Admin panel" || strings.Join(slugsOf(view, "identityProviders"), ",") == "" {
		t.Fatalf("view: %v", view)
	}
	h.noChanges(dir, "after create")

	// Settings change in place, one write per group that changed, in order.
	m = h.mark()
	h.apply(dir, siteConfig(slug, "Admin panel", `
  session_duration   = 3600
  attribute_max_age  = 900
  cimd_allowed_hosts = ["clients.example.com"]
  access_requests    = true
  enabled            = false`))
	if got := strings.Join(h.writesSince(m, slug), ","); got != "POST enabled,PATCH session,PATCH client-registration,PATCH access-requests" {
		t.Fatalf("writes: %s", got)
	}
	view = h.siteView(slug)
	if view["sessionDuration"] != float64(3600) || view["enabled"] != false || view["accessRequests"] != true {
		t.Fatalf("view: %v", view)
	}
	h.noChanges(dir, "after the update")

	// Changed in the dashboard: the plan sets it back.
	h.mustCall(http.MethodPatch, h.path("sites/"+slug+"/access-requests"), map[string]any{"enabled": false})
	if code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false"); code != 2 || !strings.Contains(flat(out), "access_requests = false -> true") {
		t.Fatalf("want the drift (%d):\n%s", code, out)
	}
	// Removed from the configuration: back to the defaults.
	h.apply(dir, siteConfig(slug, "Admin panel", ""))
	view = h.siteView(slug)
	if view["sessionDuration"] != float64(86400) || view["attributeMaxAge"] != nil || view["cimdAllowedHosts"] != nil || view["enabled"] != true {
		t.Fatalf("defaults: %v", view)
	}
	h.noChanges(dir, "after removing the settings")

	// Import (by id): no change.
	imp := t.TempDir()
	writeConfig(t, imp, siteConfig(slug, "Admin panel", ""))
	if code, out := h.tf(imp, "import", "-input=false", "authproxy_site.s", h.org+"/"+slug); code != 0 {
		t.Fatalf("import (%d):\n%s", code, out)
	}
	m = h.mark()
	h.apply(imp, siteConfig(slug, "Admin panel", ""))
	if got := h.writesSince(m, slug); len(got) != 0 {
		t.Fatalf("after import, nothing to write: %v", got)
	}
	h.tf(imp, "state", "rm", "authproxy_site.s")

	// Destroy: confirmed with the name.
	if code, out := h.tf(dir, "destroy", "-auto-approve", "-input=false"); code != 0 {
		t.Fatalf("destroy (%d):\n%s", code, out)
	}
	if r, _ := h.lastRequest("DELETE"); !strings.Contains(r, "confirm=Admin") {
		t.Fatalf("delete: %s", r)
	}
	if code, _ := h.call(http.MethodGet, h.path("sites/"+slug), nil); code != 404 {
		t.Fatalf("still there: %d", code)
	}
}

func TestEndToEndSiteRenameIsAPlanError(t *testing.T) {
	h := newHarness(t)
	slug := testSiteSlug(t, "s")
	dir := t.TempDir()
	h.apply(dir, siteConfig(slug, "Old name", ""))
	writeConfig(t, dir, siteConfig(slug, "New name", ""))
	m := h.mark()
	code, out := h.tf(dir, "apply", "-auto-approve", "-input=false")
	if code == 0 || !strings.Contains(flat(out), "fixed at creation") || strings.Contains(out, "must be replaced") {
		t.Fatalf("want a plan error (%d):\n%s", code, out)
	}
	if got := h.writesSince(m, slug); len(got) != 0 {
		t.Fatalf("nothing written: %v", got)
	}
}

func TestEndToEndSiteTypeComesFirst(t *testing.T) {
	h := newHarness(t)
	slug := testSiteSlug(t, "s")
	dir := t.TempDir()
	h.apply(dir, siteConfig(slug, slug, ""))
	m := h.mark()
	h.apply(dir, siteConfig(slug, slug, `
  site_type = "mcp"
  mcp_apps  = true
  id_jag    = true`))
	if got := strings.Join(h.writesSince(m, slug), ","); got != "PATCH type,PATCH id-jag,PATCH mcp-apps" {
		t.Fatalf("writes: %s", got)
	}
	h.noChanges(dir, "after the switch")
	// Back to web: AuthProxy turns MCP Apps and ID-JAG off with the type; the defaults agree.
	m = h.mark()
	h.apply(dir, siteConfig(slug, slug, ""))
	if got := strings.Join(h.writesSince(m, slug), ","); got != "PATCH type" {
		t.Fatalf("writes: %s", got)
	}
	view := h.siteView(slug)
	if view["siteType"] != "web" || view["mcpApps"] != false || view["idJag"] != false {
		t.Fatalf("view: %v", view)
	}
	h.noChanges(dir, "back on web")
}

func TestEndToEndSiteChecksTheConfigurationInThePlan(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	for _, c := range []struct{ config, want string }{
		{`
resource "authproxy_site" "s" {
  slug = "a-site"
  name = "A"
}`, "No backend"},
		{`
resource "authproxy_site" "s" {
  slug        = "a-site"
  name        = "A"
  backend_url = "https://b.example.com"
  template    = "sample_app"
}`, "Conflicting backends"},
		{`
resource "authproxy_site" "s" {
  slug      = "a-site"
  name      = "A"
  template  = "sample_app"
  site_type = "web"
}`, "Type decided by the template"},
		{`
resource "authproxy_site" "s" {
  slug             = "a-site"
  name             = "A"
  backend_url      = "https://b.example.com"
  session_duration = 7200
  session_max_lifetime = 3600
}`, "Session longer than its maximum"},
		{`
resource "authproxy_site" "s" {
  slug        = "a-site"
  name        = "A"
  backend_url = "https://b.example.com"
  mcp_apps    = true
}`, "MCP Apps need an mcp site"},
		{`
resource "authproxy_site" "s" {
  slug        = "a-site"
  name        = "A"
  backend_url = "https://b.example.com"
  id_jag      = true
}`, "ID-JAG needs an mcp or api site"},
		{`
resource "authproxy_site" "s" {
  slug        = "a-site"
  name        = "A"
  backend_url = "b.example.com"
}`, "http:// or https://"},
	} {
		writeConfig(t, dir, c.config)
		if code, out := h.tf(dir, "plan", "-input=false"); code == 0 || !strings.Contains(flat(out), c.want) {
			t.Fatalf("want %q (%d):\n%s", c.want, code, out)
		}
	}
	if h.count("POST") != 0 {
		t.Fatal("nothing is sent for a refused plan")
	}
}

func TestEndToEndTemplateSite(t *testing.T) {
	h := newHarness(t)
	slug := testSiteSlug(t, "s")
	dir := t.TempDir()
	h.apply(dir, fmt.Sprintf(`
resource "authproxy_site" "s" {
  slug     = %q
  name     = %q
  template = "sample_app"
}
`, slug, slug))
	view := h.siteView(slug)
	if view["template"] != "sample_app" || view["siteType"] != "web" {
		t.Fatalf("view: %v", view)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "terraform.tfstate"))
	if !strings.Contains(string(raw), `"site_type": "web"`) || !strings.Contains(string(raw), `"method": "signed_jwt"`) {
		t.Fatalf("the template's type and identity assertion are read:\n%s", raw)
	}
	h.noChanges(dir, "after create")
}

func TestEndToEndTunnelSite(t *testing.T) {
	h := newHarness(t)
	slug := testSiteSlug(t, "s")
	dir := t.TempDir()
	tunnelConfig := func(hint string) string {
		return fmt.Sprintf(`
resource "authproxy_site" "s" {
  slug   = %q
  name   = %q
  tunnel = { local_url_hint = %q }
}
`, slug, slug, hint)
	}
	h.apply(dir, tunnelConfig("http://localhost:3000"))
	if _, b := h.lastRequest("POST"); fmt.Sprint(b["tunnel"]) != "map[localUrlHint:http://localhost:3000]" || b["backendUrl"] != nil {
		t.Fatalf("create: %v", b)
	}
	h.noChanges(dir, "after create")
	m := h.mark()
	h.apply(dir, tunnelConfig("http://localhost:4000"))
	if got := strings.Join(h.writesSince(m, slug), ","); got != "PATCH tunnel" {
		t.Fatalf("writes: %s", got)
	}
	h.noChanges(dir, "after the hint")
	// To a public backend, then back to the tunnel.
	m = h.mark()
	h.apply(dir, siteConfig(slug, slug, ""))
	if got := strings.Join(h.writesSince(m, slug), ","); got != "PATCH backend" {
		t.Fatalf("writes: %s", got)
	}
	h.noChanges(dir, "on a public backend")
	m = h.mark()
	h.apply(dir, tunnelConfig("http://localhost:4000"))
	if got := strings.Join(h.writesSince(m, slug), ","); got != "PATCH tunnel" {
		t.Fatalf("writes: %s", got)
	}
	h.noChanges(dir, "back on the tunnel")
}

func TestEndToEndSiteDeletedOutsideTerraformIsRecreated(t *testing.T) {
	h := newHarness(t)
	slug := testSiteSlug(t, "s")
	dir := t.TempDir()
	h.apply(dir, siteConfig(slug, slug, ""))
	h.deleteOutside("sites", slug)
	if code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false"); code != 2 || !strings.Contains(out, "authproxy_site.s will be created") {
		t.Fatalf("want a create (%d):\n%s", code, out)
	}
}

// A site and an attachment in one configuration: the built-ins the site starts with are adopted by the attachments.
func TestEndToEndSiteWithAttachments(t *testing.T) {
	h := newHarness(t)
	slug := testSiteSlug(t, "s")
	dir := t.TempDir()
	h.apply(dir, fmt.Sprintf(`
resource "authproxy_site" "s" {
  slug                       = %[1]q
  name                       = %[1]q
  backend_url                = "https://backend.example.com"
  initial_identity_providers = ["github"]
}

resource "authproxy_site_identity_provider" "github" {
  site              = authproxy_site.s.slug
  identity_provider = "github"
}
`, slug))
	if got := strings.Join(slugsOf(h.siteView(slug), "identityProviders"), ","); got != "github" {
		t.Fatalf("identity providers: %s", got)
	}
	h.noChanges(dir, "after create")
	if code, out := h.tf(dir, "destroy", "-auto-approve", "-input=false"); code != 0 {
		t.Fatalf("destroy (%d):\n%s", code, out)
	}
}

// Renamed in the dashboard, then destroyed without a refresh: the delete is confirmed with the name AuthProxy holds.
func TestEndToEndSiteDestroyAfterARenameInTheDashboard(t *testing.T) {
	h := newHarness(t)
	h.skipInContract("the API has no rename operation")
	slug := testSiteSlug(t, "s")
	dir := t.TempDir()
	h.apply(dir, siteConfig(slug, "Old name", ""))
	h.api.mu.Lock()
	h.api.siteMap[slug].name = "Renamed"
	h.api.mu.Unlock()
	if code, out := h.tf(dir, "destroy", "-auto-approve", "-input=false", "-refresh=false"); code != 0 {
		t.Fatalf("destroy (%d):\n%s", code, out)
	}
	if r, _ := h.lastRequest("DELETE"); !strings.Contains(r, "confirm=Renamed") {
		t.Fatalf("delete: %s", r)
	}
}
