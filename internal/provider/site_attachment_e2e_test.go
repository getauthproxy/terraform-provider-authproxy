package provider

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// newSite creates a site through the API (sites aren't a resource yet), deleted before the destroys with its own
// "<slug>-access" policy. Its slug ends with `suffix`, so one test can make several.
func (h *harness) newSite(siteType, suffix string) string {
	h.t.Helper()
	slug := siteSlug(h.t.Name())
	if len(slug) > 40 {
		slug = strings.TrimRight(slug[:40], "-")
	}
	slug += "-" + suffix
	h.mustCall(http.MethodPost, h.path("sites"), map[string]any{"name": slug, "slug": slug, "backendUrl": "https://example.com", "siteType": siteType})
	h.t.Cleanup(func() {
		if code, out := h.call(http.MethodDelete, h.path("sites/"+slug+"?confirm="+slug), nil); code != 200 && code != 404 {
			h.t.Logf("cleanup: delete sites/%s: %d %v", slug, code, out)
		}
		policy := slug + "-access"
		if code, out := h.call(http.MethodDelete, h.path("access-policies/"+policy+"?confirm="+policy), nil); code != 200 && code != 404 {
			h.t.Logf("cleanup: delete access-policies/%s: %d %v", policy, code, out)
		}
	})
	return slug
}

// siteView: the site as sites_get shows it.
func (h *harness) siteView(slug string) map[string]any {
	h.t.Helper()
	site, _ := h.mustCall(http.MethodGet, h.path("sites/"+slug), nil)["site"].(map[string]any)
	return site
}

// slugsOf: the slugs of a site view's attachment list, in order.
func slugsOf(site map[string]any, field string) []string {
	out := []string{}
	list, _ := site[field].([]any)
	for _, e := range list {
		m, _ := e.(map[string]any)
		s, _ := m["slug"].(string)
		out = append(out, s)
	}
	return out
}

func (h *harness) noChanges(dir, when string) {
	h.t.Helper()
	if code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false"); code != 0 {
		h.t.Fatalf("no changes expected %s (%d):\n%s", when, code, out)
	}
}

func TestEndToEndSiteServiceAccountAttachmentLifecycle(t *testing.T) {
	h := newHarness(t)
	site := h.newSite("api", "api")
	other := h.newSite("api", "api2")
	dir := t.TempDir()
	config := func(s string) string {
		return fmt.Sprintf(`
resource "authproxy_service_account" "ci" {
  slug   = "tf-att-ci"
  name   = "CI"
  scopes = "mcp:use"
}

resource "authproxy_site_service_account" "ci" {
  site            = %q
  service_account = authproxy_service_account.ci.slug
}
`, s)
	}
	h.apply(dir, config(site))
	post, b := h.lastRequest("POST")
	if !strings.HasPrefix(post, "POST "+h.path("sites/"+site+"/service-accounts/attach")) || b["serviceAccount"] != "tf-att-ci" || len(b) != 1 {
		t.Fatalf("attach: %s %v", post, b)
	}
	if got := slugsOf(h.siteView(site), "serviceAccounts"); strings.Join(got, ",") != "tf-att-ci" {
		t.Fatalf("site: %v", got)
	}
	h.noChanges(dir, "after create")
	if raw, _ := os.ReadFile(filepath.Join(dir, "terraform.tfstate")); !strings.Contains(string(raw), `"id": "`+h.org+"/"+site+`/tf-att-ci"`) {
		t.Fatalf("state:\n%s", raw)
	}

	// Import elsewhere, by id: nothing to change.
	imp := t.TempDir()
	writeConfig(t, imp, fmt.Sprintf(`
resource "authproxy_site_service_account" "ci" {
  site            = %q
  service_account = "tf-att-ci"
}
`, site))
	if code, out := h.tf(imp, "import", "-input=false", "authproxy_site_service_account.ci", h.org+"/"+site+"/tf-att-ci"); code != 0 {
		t.Fatalf("import (%d):\n%s", code, out)
	}
	h.noChanges(imp, "after import")
	h.tf(imp, "state", "rm", "authproxy_site_service_account.ci")

	// Detached outside Terraform: the next plan attaches it again.
	h.mustCall(http.MethodPost, h.path("sites/"+site+"/service-accounts/detach"), map[string]any{"serviceAccount": "tf-att-ci"})
	if code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false"); code != 2 || !strings.Contains(out, "will be created") {
		t.Fatalf("want a create (%d):\n%s", code, out)
	}
	h.apply(dir, config(site))
	h.noChanges(dir, "after re-attach")

	// Another site: detach from the first, attach to the second.
	out := h.apply(dir, config(other))
	if !strings.Contains(out, "must be replaced") {
		t.Fatalf("a site change replaces:\n%s", out)
	}
	if got := slugsOf(h.siteView(site), "serviceAccounts"); len(got) != 0 {
		t.Fatalf("still on the first site: %v", got)
	}
	if got := slugsOf(h.siteView(other), "serviceAccounts"); strings.Join(got, ",") != "tf-att-ci" {
		t.Fatalf("not on the second site: %v", got)
	}

	// Destroy detaches, then deletes the account.
	if code, out := h.tf(dir, "destroy", "-auto-approve", "-input=false"); code != 0 {
		t.Fatalf("destroy (%d):\n%s", code, out)
	}
	if got := slugsOf(h.siteView(other), "serviceAccounts"); len(got) != 0 {
		t.Fatalf("destroy left it attached: %v", got)
	}
}

func TestEndToEndAttachmentsToAWebSiteAreRefusedByAuthProxy(t *testing.T) {
	h := newHarness(t)
	site := h.newSite("web", "web")
	dir := t.TempDir()
	writeConfig(t, dir, fmt.Sprintf(`
resource "authproxy_registered_client" "app" {
  slug          = "tf-att-app"
  name          = "App"
  client_type   = "public"
  redirect_uris = ["http://127.0.0.1:8765/callback"]
}

resource "authproxy_site_registered_client" "app" {
  site              = %q
  registered_client = authproxy_registered_client.app.slug
}
`, site))
	code, out := h.tf(dir, "apply", "-auto-approve", "-input=false")
	if code == 0 || !strings.Contains(flat(out), "wrong_site_type") {
		t.Fatalf("want wrong_site_type (%d):\n%s", code, out)
	}
	if raw, _ := os.ReadFile(filepath.Join(dir, "terraform.tfstate")); strings.Contains(string(raw), "authproxy_site_registered_client") {
		t.Fatalf("a refused attach is not in state:\n%s", raw)
	}
}

func TestEndToEndSiteRegisteredClientAttachment(t *testing.T) {
	h := newHarness(t)
	site := h.newSite("mcp", "mcp")
	dir := t.TempDir()
	h.apply(dir, fmt.Sprintf(`
resource "authproxy_registered_client" "app" {
  slug          = "tf-att-app"
  name          = "App"
  client_type   = "public"
  redirect_uris = ["http://127.0.0.1:8765/callback"]
}

resource "authproxy_site_registered_client" "app" {
  site              = %q
  registered_client = authproxy_registered_client.app.slug
}
`, site))
	if got := slugsOf(h.siteView(site), "registeredClients"); strings.Join(got, ",") != "tf-att-app" {
		t.Fatalf("site: %v", got)
	}
	h.noChanges(dir, "after create")
	if code, out := h.tf(dir, "destroy", "-auto-approve", "-input=false"); code != 0 {
		t.Fatalf("destroy (%d):\n%s", code, out)
	}
	if got := slugsOf(h.siteView(site), "registeredClients"); len(got) != 0 {
		t.Fatalf("destroy left it attached: %v", got)
	}
}

func idpAttachConfig(site string) string {
	return fmt.Sprintf(`
resource "authproxy_site_identity_provider" "microsoft" {
  site              = %q
  identity_provider = "microsoft"
}
`, site)
}

// No position (ADR-067 §16 "Attachment order"): an attachment made by Terraform goes last and never moves the site's
// existing ones, a reorder in the dashboard is no change, and the attach never sends a position.
func TestEndToEndAnAttachmentGoesLastAndTheOrderIsLeftToTheDashboard(t *testing.T) {
	h := newHarness(t)
	site := h.newSite("web", "web") // google, github
	dir := t.TempDir()
	h.apply(dir, idpAttachConfig(site))
	if _, b := h.lastRequest("POST"); b["identityProvider"] != "microsoft" || b["position"] != nil {
		t.Fatalf("attach: %v", b)
	}
	if got := strings.Join(slugsOf(h.siteView(site), "identityProviders"), ","); got != "google,github,microsoft" {
		t.Fatalf("added last, the others in place: %s", got)
	}
	h.noChanges(dir, "after create")

	// Reordered in the dashboard: no change for Terraform, and nothing in state holds an order.
	h.mustCall(http.MethodPost, h.path("sites/"+site+"/identity-providers/attach"), map[string]any{"identityProvider": "microsoft", "position": 0})
	h.noChanges(dir, "after a reorder in the dashboard")
	if raw, _ := os.ReadFile(filepath.Join(dir, "terraform.tfstate")); strings.Contains(string(raw), `"position"`) {
		t.Fatalf("state:\n%s", raw)
	}

	// A configuration that still sets `position` is refused at plan time (the attribute is gone).
	bad := t.TempDir()
	writeConfig(t, bad, strings.Replace(idpAttachConfig(site), `"microsoft"
}`, `"microsoft"
  position          = 0
}`, 1))
	if code, out := h.tf(bad, "plan", "-input=false"); code == 0 || !strings.Contains(flat(out), "position") {
		t.Fatalf("want an unsupported-argument error (%d):\n%s", code, out)
	}

	if code, out := h.tf(dir, "destroy", "-auto-approve", "-input=false"); code != 0 {
		t.Fatalf("destroy (%d):\n%s", code, out)
	}
	if got := strings.Join(slugsOf(h.siteView(site), "identityProviders"), ","); got != "google,github" {
		t.Fatalf("after destroy: %s", got)
	}
}

func TestEndToEndTheLastIdentityProviderOfAWebSiteStaysOnDestroy(t *testing.T) {
	h := newHarness(t)
	site := h.newSite("web", "web") // google, github
	dir := t.TempDir()
	config := fmt.Sprintf(`
resource "authproxy_site_identity_provider" "google" {
  site              = %q
  identity_provider = "google"
}
`, site)
	h.apply(dir, config) // adopts the built-in the site already has
	h.noChanges(dir, "after adopting")
	h.mustCall(http.MethodPost, h.path("sites/"+site+"/identity-providers/detach"), map[string]any{"identityProvider": "github"})
	code, out := h.tf(dir, "destroy", "-auto-approve", "-input=false")
	if code != 0 || !strings.Contains(flat(out), "The identity provider stays on the site") {
		t.Fatalf("want a warning, not an error (%d):\n%s", code, out)
	}
	if got := strings.Join(slugsOf(h.siteView(site), "identityProviders"), ","); got != "google" {
		t.Fatalf("the last provider stays: %s", got)
	}
	if raw, _ := os.ReadFile(filepath.Join(dir, "terraform.tfstate")); strings.Contains(string(raw), "authproxy_site_identity_provider") {
		t.Fatalf("removed from state:\n%s", raw)
	}
}

func TestEndToEndSiteAccessPolicyAttachment(t *testing.T) {
	h := newHarness(t)
	site := h.newSite("web", "web") // its own <site>-access policy
	dir := t.TempDir()
	config := func() string {
		return fmt.Sprintf(`
resource "authproxy_access_policy" "staff" {
  slug  = "tf-att-staff"
  name  = "Staff"
  rules = { domains = ["example.com"] }
}

resource "authproxy_site_access_policy" "staff" {
  site          = %q
  access_policy = authproxy_access_policy.staff.slug
}
`, site)
	}
	h.apply(dir, config())
	if got := strings.Join(slugsOf(h.siteView(site), "accessPolicies"), ","); got != site+"-access,tf-att-staff" {
		t.Fatalf("added last: %s", got)
	}
	h.noChanges(dir, "after create")

	// The site deleted outside Terraform: its attachments are gone with it (re-created against a missing site fails).
	h.deleteOutside("sites", site)
	if code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false"); code != 2 || !strings.Contains(out, "authproxy_site_access_policy.staff will be created") {
		t.Fatalf("want a create (%d):\n%s", code, out)
	}
	// A destroy that didn't refresh: the detach's 404 (no such site) is the attachment already gone.
	if code, out := h.tf(dir, "destroy", "-auto-approve", "-input=false", "-refresh=false"); code != 0 {
		t.Fatalf("destroy (%d):\n%s", code, out)
	}
}

func TestEndToEndAnAttachmentOfAHiddenOrganizationIsAnErrorNotADeletion(t *testing.T) {
	h := newHarness(t)
	site := h.newSite("api", "api")
	dir := t.TempDir()
	h.apply(dir, fmt.Sprintf(`
resource "authproxy_rate_limit_policy" "p" {
  slug                = "tf-att-p"
  name                = "P"
  requests_per_minute = 60
}

resource "authproxy_site_rate_limit_policy" "caller" {
  site   = %q
  scope  = "caller"
  policy = authproxy_rate_limit_policy.p.slug
}
`, site))
	// Only the attachment is left in this configuration, so the error can only come from its read.
	if code, out := h.tf(dir, "state", "rm", "authproxy_rate_limit_policy.p"); code != 0 {
		t.Fatalf("state rm (%d):\n%s", code, out)
	}
	writeConfig(t, dir, fmt.Sprintf(`
resource "authproxy_site_rate_limit_policy" "caller" {
  site   = %q
  scope  = "caller"
  policy = "tf-att-p"
}
`, site))
	h.noChanges(dir, "with only the attachment")
	h.hideOrg(true)
	code, out := h.tf(dir, "plan", "-refresh-only", "-input=false")
	if code == 0 || !strings.Contains(flat(out), "can't find the organization") {
		t.Fatalf("want the organization error (%d):\n%s", code, out)
	}
	h.hideOrg(false)
	h.noChanges(dir, "with the organization back")
}

func rlAttachConfig(site, policy string) string {
	return fmt.Sprintf(`
resource "authproxy_rate_limit_policy" "slow" {
  slug                = "tf-att-slow"
  name                = "Slow"
  requests_per_minute = 10
}

resource "authproxy_rate_limit_policy" "fast" {
  slug                = "tf-att-fast"
  name                = "Fast"
  requests_per_minute = 1000
}

resource "authproxy_site_rate_limit_policy" "caller" {
  site   = %q
  scope  = "caller"
  policy = authproxy_rate_limit_policy.%s.slug
}
`, site, policy)
}

func TestEndToEndSiteRateLimitPolicySwapsInPlace(t *testing.T) {
	h := newHarness(t)
	site := h.newSite("api", "api")
	dir := t.TempDir()
	h.apply(dir, rlAttachConfig(site, "slow"))
	if _, b := h.lastRequest("POST"); b["scope"] != "caller" || b["policy"] != "tf-att-slow" {
		t.Fatalf("attach: %v", b)
	}
	h.noChanges(dir, "after create")
	out := h.apply(dir, rlAttachConfig(site, "fast"))
	if !strings.Contains(out, "updated in-place") {
		t.Fatalf("a policy change is in place:\n%s", out)
	}
	limits, _ := h.siteView(site)["rateLimits"].(map[string]any)
	if caller, _ := limits["caller"].(map[string]any); caller["slug"] != "tf-att-fast" {
		t.Fatalf("site: %v", limits)
	}
	// Changed outside Terraform: drift shows.
	h.mustCall(http.MethodPost, h.path("sites/"+site+"/rate-limit-policies/attach"), map[string]any{"scope": "caller", "policy": "tf-att-slow"})
	if code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false"); code != 2 || !strings.Contains(flat(out), `policy = "tf-att-slow" -> "tf-att-fast"`) {
		t.Fatalf("drift (%d):\n%s", code, out)
	}
	h.apply(dir, rlAttachConfig(site, "fast"))

	imp := t.TempDir()
	writeConfig(t, imp, fmt.Sprintf(`
resource "authproxy_site_rate_limit_policy" "caller" {
  site   = %q
  scope  = "caller"
  policy = "tf-att-fast"
}
`, site))
	if code, out := h.tf(imp, "import", "-input=false", "authproxy_site_rate_limit_policy.caller", h.org+"/"+site+"/caller"); code != 0 {
		t.Fatalf("import (%d):\n%s", code, out)
	}
	h.noChanges(imp, "after import")
	h.tf(imp, "state", "rm", "authproxy_site_rate_limit_policy.caller")

	if code, out := h.tf(dir, "destroy", "-auto-approve", "-input=false"); code != 0 {
		t.Fatalf("destroy (%d):\n%s", code, out)
	}
	limits, _ = h.siteView(site)["rateLimits"].(map[string]any)
	if limits["caller"] != nil {
		t.Fatalf("destroy left the limit: %v", limits)
	}
}

func mcpAttachConfig(site, attachment string) string {
	return mcpAttachConfigWith(site, "", attachment)
}

func mcpAttachConfigWith(site, server, attachment string) string {
	return fmt.Sprintf(`
resource "authproxy_mcp_server" "wiki" {
  slug = "tf-att-wiki"
  name = "Wiki"
  url  = "https://mcp.example.com/mcp"%s
}

resource "authproxy_rate_limit_policy" "slow" {
  slug                = "tf-att-slow"
  name                = "Slow"
  requests_per_minute = 10
}

resource "authproxy_site_mcp_server" "wiki" {
  site       = %q
  mcp_server = authproxy_mcp_server.wiki.slug%s
}
`, server, site, attachment)
}

func TestEndToEndSiteMCPServerAttachment(t *testing.T) {
	h := newHarness(t)
	site := h.newSite("mcp", "mcp")
	dir := t.TempDir()

	// Defaults: AuthProxy picks the namespace; on; no overrides (sent as null).
	h.apply(dir, mcpAttachConfig(site, ""))
	_, b := h.lastRequest("POST")
	if _, sent := b["namespace"]; sent || b["enabled"] != true || b["toolFilterOverride"] != nil || b["requiredScopeOverride"] != nil {
		t.Fatalf("attach: %v", b)
	}
	if v, sent := b["toolFilterOverride"]; !sent || v != nil {
		t.Fatalf("the filter override is sent as null: %v", b)
	}
	h.noChanges(dir, "after create")
	raw, _ := os.ReadFile(filepath.Join(dir, "terraform.tfstate"))
	if !strings.Contains(string(raw), `"namespace": "tf-att-wiki"`) {
		t.Fatalf("the namespace AuthProxy picked is in state:\n%s", raw)
	}

	// Every setting.
	full := `
  namespace               = "wiki"
  enabled                 = false
  required_scope_override = ""
  tool_filter_override = {
    mode  = "deny"
    tools = ["delete_page"]
  }`
	out := h.apply(dir, mcpAttachConfig(site, full))
	if !strings.Contains(out, "updated in-place") {
		t.Fatalf("settings change in place:\n%s", out)
	}
	_, b = h.lastRequest("POST")
	filter, _ := b["toolFilterOverride"].(map[string]any)
	if b["namespace"] != "wiki" || b["enabled"] != false || b["requiredScopeOverride"] != "" || filter["mode"] != "deny" {
		t.Fatalf("re-attach: %v", b)
	}
	if _, sent := b["position"]; sent {
		t.Fatalf("an attach never sends a position (it would undo a reorder in the dashboard): %v", b)
	}
	h.noChanges(dir, "with every setting")

	// The server turned off for the organization: the attachment's own switch is unchanged (no drift).
	on := strings.Replace(full, "enabled                 = false", "enabled                 = true", 1)
	h.apply(dir, mcpAttachConfigWith(site, "\n  enabled = false", on))
	h.noChanges(dir, "with the server off for the organization")
	if servers, _ := h.siteView(site)["mcpServers"].([]any); len(servers) != 1 || servers[0].(map[string]any)["attachmentEnabled"] != true ||
		servers[0].(map[string]any)["enabled"] != false {
		t.Fatalf("site: %v", servers)
	}
	h.apply(dir, mcpAttachConfig(site, on))

	// Overrides changed outside Terraform: drift shows.
	h.mustCall(http.MethodPost, h.path("sites/"+site+"/mcp-servers/attach"), map[string]any{"mcpServer": "tf-att-wiki", "requiredScopeOverride": "mcp:wiki"})
	// (OpenTofu prints an empty text as null.)
	if code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false"); code != 2 || !strings.Contains(flat(out), `required_scope_override = "mcp:wiki" -> `) {
		t.Fatalf("drift (%d):\n%s", code, out)
	}

	// Overrides removed from the configuration are cleared; the namespace stays.
	h.apply(dir, mcpAttachConfig(site, ""))
	_, b = h.lastRequest("POST")
	if b["namespace"] != "wiki" || b["toolFilterOverride"] != nil || b["requiredScopeOverride"] != nil || b["enabled"] != true {
		t.Fatalf("cleared: %v", b)
	}
	h.noChanges(dir, "after clearing")
	servers, _ := h.siteView(site)["mcpServers"].([]any)
	if s := servers[0].(map[string]any); s["toolFilterOverride"] != nil || s["requiredScopeOverride"] != nil || s["namespace"] != "wiki" {
		t.Fatalf("site: %v", s)
	}

	// Import: nothing to change.
	imp := t.TempDir()
	writeConfig(t, imp, fmt.Sprintf(`
resource "authproxy_site_mcp_server" "wiki" {
  site       = %q
  mcp_server = "tf-att-wiki"
  namespace  = "wiki"
}
`, site))
	if code, out := h.tf(imp, "import", "-input=false", "authproxy_site_mcp_server.wiki", h.org+"/"+site+"/tf-att-wiki"); code != 0 {
		t.Fatalf("import (%d):\n%s", code, out)
	}
	h.noChanges(imp, "after import")
	h.tf(imp, "state", "rm", "authproxy_site_mcp_server.wiki")

	// A tool limit needs a namespace of the site.
	tool := func(name string) string {
		return mcpAttachConfig(site, "\n  namespace = \"wiki\"") + fmt.Sprintf(`
resource "authproxy_site_tool_rate_limit_policy" "t" {
  site   = %q
  tool   = %q
  policy = authproxy_rate_limit_policy.slow.slug
  depends_on = [authproxy_site_mcp_server.wiki]
}
`, site, name)
	}
	writeConfig(t, dir, tool("nope__*"))
	if code, out := h.tf(dir, "apply", "-auto-approve", "-input=false"); code == 0 || !strings.Contains(flat(out), "nope") {
		t.Fatalf("want the unknown namespace refused (%d):\n%s", code, out)
	}
	h.apply(dir, tool("wiki__*"))
	limits, _ := h.siteView(site)["rateLimits"].(map[string]any)
	if tools, _ := limits["tools"].([]any); len(tools) != 1 || tools[0].(map[string]any)["tool"] != "wiki__*" {
		t.Fatalf("site: %v", limits)
	}
	h.noChanges(dir, "with a tool limit")
	if code, out := h.tf(dir, "destroy", "-auto-approve", "-input=false"); code != 0 {
		t.Fatalf("destroy (%d):\n%s", code, out)
	}
	view := h.siteView(site)
	limits, _ = view["rateLimits"].(map[string]any)
	if tools, _ := limits["tools"].([]any); len(tools) != 0 || len(slugsOf(view, "mcpServers")) != 0 {
		t.Fatalf("destroy left: %v", view)
	}
}

func TestEndToEndAttachmentValuesAreCheckedInThePlan(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	writeConfig(t, dir, `
resource "authproxy_site_tool_rate_limit_policy" "t" {
  site   = "a-site"
  tool   = "create_issue"
  policy = "p"
}

resource "authproxy_site_rate_limit_policy" "s" {
  site   = "a-site"
  scope  = "everyone"
  policy = "p"
}

resource "authproxy_site_mcp_server" "m" {
  site       = "a-site"
  mcp_server = "wiki"
  namespace  = "Wiki"
}
`)
	code, out := h.tf(dir, "plan", "-input=false")
	f := flat(out)
	for _, want := range []string{"github__create_issue", `"everyone"`, `"Wiki"`} {
		if code == 0 || !strings.Contains(f, want) {
			t.Fatalf("want %s refused (%d):\n%s", want, code, out)
		}
	}
	if h.count("POST") != 0 {
		t.Fatal("nothing is sent for a refused plan")
	}
}

func TestEndToEndAnAttachmentImportIdIsChecked(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	writeConfig(t, dir, `
resource "authproxy_site_service_account" "x" {
  site            = "a-site"
  service_account = "ci"
}
`)
	for _, id := range []string{h.org + "/a-site", h.org + "/a-site/Not_A_Slug", h.org + "/a-site/ci/extra"} {
		if code, out := h.tf(dir, "import", "-input=false", "authproxy_site_service_account.x", id); code == 0 || !strings.Contains(out, "Invalid import id") {
			t.Fatalf("import %q (%d):\n%s", id, code, out)
		}
	}
}

func mcpServersConfig(site string, names ...string) string {
	out := ""
	for _, name := range names {
		out += fmt.Sprintf(`
resource "authproxy_mcp_server" "%[1]s" {
  slug = "tf-att-%[1]s"
  name = "%[1]s"
  url  = "https://mcp.example.com/%[1]s"
}

resource "authproxy_site_mcp_server" "%[1]s" {
  site       = %[2]q
  mcp_server = authproxy_mcp_server.%[1]s.slug
}
`, name, site)
	}
	return out
}

// Siblings attached in parallel converge in one apply; removing one, or reordering them in the dashboard, plans clean
// for the others (the two loops of positions: a gap left by a removed sibling, siblings racing for places).
func TestEndToEndSiblingAttachmentsConvergeWhateverTheOrder(t *testing.T) {
	h := newHarness(t)
	site := h.newSite("mcp", "mcp")
	dir := t.TempDir()
	h.apply(dir, mcpServersConfig(site, "a", "b", "c", "d"))
	got := slugsOf(h.siteView(site), "mcpServers")
	sort.Strings(got)
	if strings.Join(got, ",") != "tf-att-a,tf-att-b,tf-att-c,tf-att-d" {
		t.Fatalf("attached: %v", got)
	}
	h.noChanges(dir, "after one apply")
	h.apply(dir, mcpServersConfig(site, "a", "c", "d"))
	h.noChanges(dir, "after removing one")
	h.mustCall(http.MethodPost, h.path("sites/"+site+"/mcp-servers/attach"), map[string]any{"mcpServer": "tf-att-d", "position": 0})
	h.noChanges(dir, "after a reorder in the dashboard")
	if got := strings.Join(slugsOf(h.siteView(site), "mcpServers"), ","); !strings.HasPrefix(got, "tf-att-d,") {
		t.Fatalf("the dashboard's order is kept: %s", got)
	}
}

// Destroying both identity providers of a web site: the detaches don't run at once (the server's last-provider guard
// would let both through), the second one is refused as the last, with a warning.
func TestEndToEndDestroyingEveryIdentityProviderOfAWebSiteLeavesOne(t *testing.T) {
	h := newHarness(t)
	site := h.newSite("web", "web") // google, github
	dir := t.TempDir()
	h.apply(dir, fmt.Sprintf(`
resource "authproxy_site_identity_provider" "google" {
  site              = %[1]q
  identity_provider = "google"
}

resource "authproxy_site_identity_provider" "github" {
  site              = %[1]q
  identity_provider = "github"
}
`, site))
	code, out := h.tf(dir, "destroy", "-auto-approve", "-input=false", "-parallelism=10")
	if code != 0 || strings.Count(flat(out), "The identity provider stays on the site") != 1 {
		t.Fatalf("want one warning (%d):\n%s", code, out)
	}
	if got := slugsOf(h.siteView(site), "identityProviders"); len(got) != 1 {
		t.Fatalf("one provider stays: %v", got)
	}
}

// An attachment made outside Terraform is never taken over by a create (it would overwrite its settings): import it.
func TestEndToEndCreateRefusesAnAttachmentMadeOutsideTerraform(t *testing.T) {
	h := newHarness(t)
	site := h.newSite("mcp", "mcp")
	dir := t.TempDir()
	base := `
resource "authproxy_rate_limit_policy" "p" {
  slug                = "tf-att-p"
  name                = "P"
  requests_per_minute = 60
}

resource "authproxy_rate_limit_policy" "q" {
  slug                = "tf-att-q"
  name                = "Q"
  requests_per_minute = 600
}

resource "authproxy_mcp_server" "wiki" {
  slug = "tf-att-wiki"
  name = "Wiki"
  url  = "https://mcp.example.com/mcp"
}
`
	h.apply(dir, base)
	h.mustCall(http.MethodPost, h.path("sites/"+site+"/rate-limit-policies/attach"), map[string]any{"scope": "caller", "policy": "tf-att-q"})
	h.mustCall(http.MethodPost, h.path("sites/"+site+"/mcp-servers/attach"), map[string]any{"mcpServer": "tf-att-wiki", "requiredScopeOverride": "mcp:wiki", "enabled": false})
	writeConfig(t, dir, base+fmt.Sprintf(`
resource "authproxy_site_rate_limit_policy" "caller" {
  site   = %[1]q
  scope  = "caller"
  policy = authproxy_rate_limit_policy.p.slug
}

resource "authproxy_site_mcp_server" "wiki" {
  site       = %[1]q
  mcp_server = authproxy_mcp_server.wiki.slug
}
`, site))
	code, out := h.tf(dir, "apply", "-auto-approve", "-input=false")
	if code == 0 || strings.Count(flat(out), "Already attached") != 2 || !strings.Contains(flat(out), "terraform import") {
		t.Fatalf("want both creates refused (%d):\n%s", code, out)
	}
	view := h.siteView(site)
	limits, _ := view["rateLimits"].(map[string]any)
	servers, _ := view["mcpServers"].([]any)
	if caller, _ := limits["caller"].(map[string]any); caller["slug"] != "tf-att-q" || len(servers) != 1 ||
		servers[0].(map[string]any)["requiredScopeOverride"] != "mcp:wiki" || servers[0].(map[string]any)["attachmentEnabled"] != false {
		t.Fatalf("nothing outside Terraform was changed: %v", view)
	}
	// Detach outside so the destroys of the policy and server aren't refused as in use.
	h.mustCall(http.MethodPost, h.path("sites/"+site+"/rate-limit-policies/detach"), map[string]any{"scope": "caller"})
	h.mustCall(http.MethodPost, h.path("sites/"+site+"/mcp-servers/detach"), map[string]any{"mcpServer": "tf-att-wiki"})
}

// Replacing a web site's only identity provider: the plan warns; with create_before_destroy the new one is attached
// first and the old one goes.
func TestEndToEndReplacingTheOnlyIdentityProviderOfAWebSite(t *testing.T) {
	h := newHarness(t)
	site := h.newSite("web", "web") // google, github
	h.mustCall(http.MethodPost, h.path("sites/"+site+"/identity-providers/detach"), map[string]any{"identityProvider": "github"})
	dir := t.TempDir()
	cfg := func(idp, lifecycle string) string {
		return fmt.Sprintf(`
resource "authproxy_site_identity_provider" "login" {
  site              = %q
  identity_provider = %q%s
}
`, site, idp, lifecycle)
	}
	cbd := "\n  lifecycle {\n    create_before_destroy = true\n  }"
	h.apply(dir, cfg("google", cbd))
	writeConfig(t, dir, cfg("microsoft", cbd))
	if code, out := h.tf(dir, "plan", "-input=false"); code != 0 || !strings.Contains(flat(out), "Replacing a site's identity provider") {
		t.Fatalf("want the warning (%d):\n%s", code, out)
	}
	h.apply(dir, cfg("microsoft", cbd))
	if got := strings.Join(slugsOf(h.siteView(site), "identityProviders"), ","); got != "microsoft" {
		t.Fatalf("only the new provider: %s", got)
	}
	h.noChanges(dir, "after the replacement")
}

// `-replace` of an attachment with create_before_destroy: an identity provider is refused in the plan (which can't tell
// this harmless order from the other one), any other attachment as already attached, with the way out.
func TestEndToEndReplacingAnAttachmentWithCreateBeforeDestroy(t *testing.T) {
	h := newHarness(t)
	site := h.newSite("web", "web") // google, github
	dir := t.TempDir()
	h.apply(dir, fmt.Sprintf(`
resource "authproxy_site_identity_provider" "google" {
  site              = %[1]q
  identity_provider = "google"
  lifecycle {
    create_before_destroy = true
  }
}

resource "authproxy_access_policy" "staff" {
  slug  = "tf-att-staff"
  name  = "Staff"
  rules = { domains = ["example.com"] }
}

resource "authproxy_site_access_policy" "staff" {
  site          = %[1]q
  access_policy = authproxy_access_policy.staff.slug
  lifecycle {
    create_before_destroy = true
  }
}
`, site))
	if code, out := h.tf(dir, "apply", "-auto-approve", "-input=false", "-replace=authproxy_site_identity_provider.google"); code == 0 || !strings.Contains(flat(out), "detach and attach the same identity provider") {
		t.Fatalf("replace (%d):\n%s", code, out)
	}
	if got := strings.Join(slugsOf(h.siteView(site), "identityProviders"), ","); !strings.Contains(got, "google") {
		t.Fatalf("google stays: %s", got)
	}
	h.noChanges(dir, "after the refusal")
	code, out := h.tf(dir, "apply", "-auto-approve", "-input=false", "-replace=authproxy_site_access_policy.staff")
	if code == 0 || !strings.Contains(flat(out), "Already attached") || !strings.Contains(flat(out), "without create_before_destroy") {
		t.Fatalf("want Already attached with the way out (%d):\n%s", code, out)
	}
	if got := strings.Join(slugsOf(h.siteView(site), "accessPolicies"), ","); !strings.Contains(got, "tf-att-staff") {
		t.Fatalf("still attached: %s", got)
	}
}

// A dashboard older than the provider (no attachmentEnabled) is an error, never the effective switch read as the
// attachment's.
func TestEndToEndAnOldDashboardIsAnErrorForMCPAttachments(t *testing.T) {
	h := newHarness(t)
	h.skipInContract("the dashboard under test is current")
	site := h.newSite("mcp", "mcp")
	dir := t.TempDir()
	h.apply(dir, mcpAttachConfig(site, ""))
	h.api.mu.Lock()
	h.api.oldSiteViews = true
	h.api.mu.Unlock()
	if code, out := h.tf(dir, "plan", "-input=false"); code == 0 || !strings.Contains(flat(out), "older than this provider") {
		t.Fatalf("want the error (%d):\n%s", code, out)
	}
	h.api.mu.Lock()
	h.api.oldSiteViews = false
	h.api.mu.Unlock()
}
