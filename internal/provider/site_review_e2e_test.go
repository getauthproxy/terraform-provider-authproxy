package provider

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
)

// mcpSiteConfig: an mcp site on a backend with a path.
func siteOn(slug, siteType, backend, extra string) string {
	return fmt.Sprintf(`
resource "authproxy_site" "s" {
  slug        = %[1]q
  name        = %[1]q
  site_type   = %[2]q
  backend_url = %[3]q%[4]s
}
`, slug, siteType, backend, extra)
}

// mcp → web with the backend moved to an origin: AuthProxy refuses web while the stored URL has a path, so the backend is
// written before the type; web → mcp with a path: the type first (a web site's backend can't have a path).
func TestEndToEndSiteToWebWritesTheBackendFirst(t *testing.T) {
	h := newHarness(t)
	slug := testSiteSlug(t, "s")
	dir := t.TempDir()
	h.apply(dir, siteOn(slug, "mcp", "https://backend.example.com/mcp", ""))
	m := h.mark()
	h.apply(dir, siteOn(slug, "web", "https://backend.example.com", ""))
	if got := strings.Join(h.writesSince(m, slug), ","); got != "PATCH backend,PATCH type" {
		t.Fatalf("writes: %s", got)
	}
	h.noChanges(dir, "on web")
	m = h.mark()
	h.apply(dir, siteOn(slug, "mcp", "https://backend.example.com/mcp", ""))
	if got := strings.Join(h.writesSince(m, slug), ","); got != "PATCH type,PATCH backend" {
		t.Fatalf("writes: %s", got)
	}
	h.noChanges(dir, "back on mcp")
}

// A write after the create refused (ID-JAG off on this deployment): the new site is deleted and nothing is kept, so the
// next apply is a plain create, not a replacement that fails again.
func TestEndToEndSiteFailedWriteAfterCreateDeletesTheSite(t *testing.T) {
	h := newHarness(t)
	h.skipInContract("needs ID-JAG off on the dashboard")
	slug := testSiteSlug(t, "s")
	dir := t.TempDir()
	h.api.mu.Lock()
	h.api.idJagOff = true
	h.api.mu.Unlock()
	writeConfig(t, dir, siteOn(slug, "mcp", "https://backend.example.com/mcp", "\n  id_jag = true"))
	code, out := h.tf(dir, "apply", "-auto-approve", "-input=false")
	if code == 0 || !strings.Contains(flat(out), "it was created, then deleted") || !strings.Contains(flat(out), "id_jag_disabled") {
		t.Fatalf("want the refusal and the delete (%d):\n%s", code, out)
	}
	if c, _ := h.call(http.MethodGet, h.path("sites/"+slug), nil); c != 404 {
		t.Fatalf("the site is left behind: %d", c)
	}
	if _, list := h.tf(dir, "state", "list"); strings.TrimSpace(list) != "" {
		t.Fatalf("nothing in state: %q", list)
	}
	h.applied[dir] = true
	writeConfig(t, dir, siteOn(slug, "mcp", "https://backend.example.com/mcp", ""))
	if code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false"); code != 2 || !strings.Contains(out, "authproxy_site.s will be created") {
		t.Fatalf("want a plain create (%d):\n%s", code, out)
	}
}

// The same refused by the role (a member can create a site but not turn on "Request access", nor delete a site): the
// error says the site is left behind and what to do; nothing in state.
func TestEndToEndSiteFailedWriteAfterCreateUndeletable(t *testing.T) {
	h := newHarness(t)
	h.skipInContract("the contract dashboard signs everyone in as the owner")
	slug := testSiteSlug(t, "s")
	dir := t.TempDir()
	h.api.mu.Lock()
	h.api.member = true
	h.api.mu.Unlock()
	writeConfig(t, dir, siteConfig(slug, slug, "\n  access_requests = true"))
	code, out := h.tf(dir, "apply", "-auto-approve", "-input=false")
	if code == 0 || !strings.Contains(flat(out), "deleting it failed too") || !strings.Contains(flat(out), h.org+"/"+slug) {
		t.Fatalf("want the refusal and the failed delete (%d):\n%s", code, out)
	}
	if _, list := h.tf(dir, "state", "list"); strings.TrimSpace(list) != "" {
		t.Fatalf("nothing in state: %q", list)
	}
}

// A failed update stores what AuthProxy then holds (the writes that passed), not the view from before it.
func TestEndToEndSiteFailedUpdateKeepsWhatWasWritten(t *testing.T) {
	h := newHarness(t)
	h.skipInContract("the contract dashboard signs everyone in as the owner")
	slug := testSiteSlug(t, "s")
	dir := t.TempDir()
	h.apply(dir, siteConfig(slug, slug, ""))
	h.api.mu.Lock()
	h.api.member = true
	h.api.mu.Unlock()
	writeConfig(t, dir, siteConfig(slug, slug, "\n  session_duration = 3600\n  access_requests = true"))
	if code, out := h.tf(dir, "apply", "-auto-approve", "-input=false"); code == 0 {
		t.Fatalf("want the refusal:\n%s", out)
	}
	writeConfig(t, dir, siteConfig(slug, slug, "\n  session_duration = 3600"))
	if code, out := h.tf(dir, "plan", "-refresh=false", "-detailed-exitcode", "-input=false"); code != 0 {
		t.Fatalf("the session write passed and is in state (%d):\n%s", code, out)
	}
	h.api.mu.Lock()
	h.api.member = false
	h.api.mu.Unlock()
}

// Code Mode stays as it is when the type changes (AuthProxy doesn't reset it): no unknown in the plan, no drift after.
func TestEndToEndSiteTypeChangeKeepsCodeMode(t *testing.T) {
	h := newHarness(t)
	h.skipInContract("Code Mode needs a federated MCP server and a first sign-in")
	slug := testSiteSlug(t, "s")
	dir := t.TempDir()
	h.apply(dir, siteOn(slug, "mcp", "https://backend.example.com/mcp", ""))
	h.api.mu.Lock()
	h.api.siteMap[slug].settings["codeMode"] = "opt_in"
	h.api.mu.Unlock()
	h.apply(dir, siteOn(slug, "mcp", "https://backend.example.com/mcp", ""))
	writeConfig(t, dir, siteOn(slug, "api", "https://backend.example.com/mcp", ""))
	if _, out := h.tf(dir, "plan", "-input=false"); strings.Contains(out, "code_mode") {
		t.Fatalf("code_mode is not in the plan:\n%s", out)
	}
	h.apply(dir, siteOn(slug, "api", "https://backend.example.com/mcp", ""))
	if v := h.siteView(slug); v["codeMode"] != "opt_in" {
		t.Fatalf("view: %v", v)
	}
	h.noChanges(dir, "after the type change")
}

// enabled = false on create: written first, so the new site never serves.
func TestEndToEndSiteCreatedDisabledIsDisabledFirst(t *testing.T) {
	h := newHarness(t)
	slug := testSiteSlug(t, "s")
	dir := t.TempDir()
	m := h.mark()
	h.apply(dir, siteConfig(slug, slug, "\n  enabled = false\n  session_duration = 3600"))
	if got := strings.Join(h.writesSince(m, slug), ","); got != "POST enabled,PATCH session" {
		t.Fatalf("writes: %s", got)
	}
	h.noChanges(dir, "after create")
}

// The template is used at create only: moving a sample-app site to your own backend is an in-place backend write.
func TestEndToEndTemplateSiteMovesToItsOwnBackend(t *testing.T) {
	h := newHarness(t)
	slug := testSiteSlug(t, "s")
	dir := t.TempDir()
	h.apply(dir, fmt.Sprintf(`
resource "authproxy_site" "s" {
  slug     = %[1]q
  name     = %[1]q
  template = "sample_app"
}
`, slug))
	id := h.siteView(slug)["id"]
	m := h.mark()
	h.apply(dir, siteConfig(slug, slug, ""))
	if got := strings.Join(h.writesSince(m, slug), ","); got != "PATCH backend" {
		t.Fatalf("writes: %s", got)
	}
	if v := h.siteView(slug); v["id"] != id || v["backendUrl"] != "https://backend.example.com" {
		t.Fatalf("view: %v", v)
	}
	h.noChanges(dir, "on its own backend")
	// Another template in the configuration later: a warning, no replacement.
	writeConfig(t, dir, fmt.Sprintf(`
resource "authproxy_site" "s" {
  slug     = %[1]q
  name     = %[1]q
  template = "openapi_petstore"
}
`, slug))
	code, out := h.tf(dir, "apply", "-auto-approve", "-input=false")
	if code != 0 || strings.Contains(out, "must be replaced") || !strings.Contains(flat(out), "used at create only") {
		t.Fatalf("want an in-place change with a warning (%d):\n%s", code, out)
	}
	if v := h.siteView(slug); v["id"] != id {
		t.Fatalf("replaced: %v", v)
	}
	h.noChanges(dir, "after the recorded change")
}

// initial_identity_providers after an import: recorded from the configuration without a write; a later change warns and writes nothing.
func TestEndToEndSiteInitialIdentityProvidersAfterImport(t *testing.T) {
	h := newHarness(t)
	slug := testSiteSlug(t, "s")
	dir := t.TempDir()
	h.apply(dir, siteConfig(slug, slug, ""))
	h.tf(dir, "state", "rm", "authproxy_site.s")
	delete(h.applied, dir)
	imp := t.TempDir()
	config := func(p string) string { return siteConfig(slug, slug, "\n  initial_identity_providers = ["+p+"]") }
	writeConfig(t, imp, config(`"github"`))
	if code, out := h.tf(imp, "import", "-input=false", "authproxy_site.s", h.org+"/"+slug); code != 0 {
		t.Fatalf("import (%d):\n%s", code, out)
	}
	h.applied[imp] = true
	// The import can't know the value the site was created with: the first apply records the configured one (Terraform
	// plans a configured value as configured), with no write and no warning; nothing after.
	m0 := h.mark()
	if code, out := h.tf(imp, "apply", "-auto-approve", "-input=false"); code != 0 || strings.Contains(out, "used at create only") ||
		strings.Contains(out, "must be replaced") {
		t.Fatalf("want a silent record (%d):\n%s", code, out)
	}
	if got := h.writesSince(m0, slug); len(got) != 0 {
		t.Fatalf("nothing written: %v", got)
	}
	h.noChanges(imp, "after import")
	writeConfig(t, imp, config(`"microsoft"`))
	m := h.mark()
	code, out := h.tf(imp, "apply", "-auto-approve", "-input=false")
	if code != 0 || !strings.Contains(flat(out), "used at create only") {
		t.Fatalf("want a warning (%d):\n%s", code, out)
	}
	if got := h.writesSince(m, slug); len(got) != 0 {
		t.Fatalf("nothing written: %v", got)
	}
	h.noChanges(imp, "after the change")
}

// A name change with a replacement (here the organization) is the replacement, not the rename error.
func TestEndToEndSiteRenameWithAReplacementIsNotAnError(t *testing.T) {
	h := newHarness(t)
	slug := testSiteSlug(t, "s")
	dir := t.TempDir()
	h.apply(dir, siteConfig(slug, "Old name", ""))
	writeConfig(t, dir, siteConfig(slug+"-2", "New name", ""))
	if code, out := h.tf(dir, "plan", "-input=false"); code != 0 || strings.Contains(out, "fixed at creation") || !strings.Contains(out, "must be replaced") {
		t.Fatalf("want a replacement (%d):\n%s", code, out)
	}
}

func TestEndToEndSiteChecksMoreOfTheConfigurationInThePlan(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	tpl := func(name, extra string) string {
		return fmt.Sprintf("\nresource \"authproxy_site\" \"s\" {\n  slug = \"a-site\"\n  name = \"A\"\n  template = %q%s\n}", name, extra)
	}
	for _, c := range []struct{ config, want string }{
		{siteConfig("a-site", "A", "\n  identity_assertion = { method = \"none\", header_name = \"X-Id\" }"), "Settings of a signed JWT"},
		{siteConfig("a-site", "A", "\n  identity_assertion = { method = \"none\", ttl_seconds = 60 }"), "Settings of a signed JWT"},
		{siteConfig("a-site", "A", "\n  cimd_allowed_hosts = [\"https://claude.ai\"]"), "host name such as claude.ai"},
		{siteConfig("a-site", "A", "\n  cimd_allowed_hosts = [\"localhost\"]"), "host name such as claude.ai"},
		{tpl("sample_app", "\n  mcp_apps = true"), "MCP Apps need an mcp site"},
		{tpl("sample_app", "\n  id_jag = true"), "ID-JAG needs an mcp or api site"},
		{tpl("sample_app", "\n  template_option = \"api\"\n  mcp_apps = true"), "MCP Apps need an mcp site"},
		{siteOn("a-site", "web", "https://b.example.com/app", ""), "origin"},
	} {
		writeConfig(t, dir, c.config)
		if code, out := h.tf(dir, "plan", "-input=false"); code == 0 || !strings.Contains(flat(out), c.want) {
			t.Fatalf("want %q (%d):\n%s", c.want, code, out)
		}
	}
	// Accepted: @verified, a template with its own type's switches, an mcp backend with a path.
	for _, config := range []string{
		siteConfig("a-site", "A", "\n  cimd_allowed_hosts = [\"@verified\", \"claude.ai\"]"),
		tpl("public_mcp", "\n  mcp_apps = true"),
		tpl("sample_app", "\n  template_option = \"api\"\n  id_jag = true"),
		siteOn("a-site", "mcp", "https://b.example.com/mcp", ""),
	} {
		writeConfig(t, dir, config)
		if code, out := h.tf(dir, "plan", "-input=false"); code != 0 {
			t.Fatalf("want a plan (%d):\n%s", code, out)
		}
	}
	if h.count("POST") != 0 {
		t.Fatal("nothing is sent for a plan")
	}
}
