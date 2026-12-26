package provider

import (
	"net/http"
	"strings"
	"testing"
)

// plannedThenChanged plans `config`, runs `change` (somebody in the dashboard), then applies the saved plan and returns its
// exit code and output.
func (h *harness) plannedThenChanged(dir, config string, change func()) (int, string) {
	h.t.Helper()
	writeConfig(h.t, dir, config)
	if code, out := h.tf(dir, "plan", "-out=saved.tfplan", "-input=false"); code != 0 {
		h.t.Fatalf("plan failed (%d):\n%s", code, out)
	}
	change()
	return h.tf(dir, "apply", "-input=false", "saved.tfplan")
}

// refusedAsChanged checks the diagnostic: what happened, that nothing was written, and what to do.
func refusedAsChanged(t *testing.T, code int, out string) {
	t.Helper()
	flat := strings.Join(strings.Fields(strings.ReplaceAll(out, "│", " ")), " ")
	for _, want := range []string{"it changed meanwhile", "Somebody changed this in AuthProxy", "Nothing was written here", "Run `terraform plan` again"} {
		if code == 0 || !strings.Contains(flat, want) {
			t.Fatalf("want a refusal with %q, got (%d):\n%s", want, code, out)
		}
	}
}

// Every updatable entity: a change made in the dashboard between the plan and the apply is refused, not undone; the next
// plan shows it, and applying that plan is a decision the person saw.
func TestEndToEndUpdateNeverUndoesAnUnseenChange(t *testing.T) {
	cases := []struct {
		name, collection, envelope, resource string
		before, after                        string // configurations
		outside                              map[string]any
	}{
		{"access policy", "access-policies", "accessPolicy", "authproxy_access_policy.x",
			`resource "authproxy_access_policy" "x" {
  name  = "Staff"
  slug  = "staff"
  rules = { emails = ["ann@acme.com", "bob@acme.com"] }
}`, `resource "authproxy_access_policy" "x" {
  name  = "All staff"
  slug  = "staff"
  rules = { emails = ["ann@acme.com", "bob@acme.com"] }
}`, map[string]any{"rules": map[string]any{"emails": []any{"ann@acme.com"}}}},
		{"service account", "service-accounts", "serviceAccount", "authproxy_service_account.x",
			`resource "authproxy_service_account" "x" {
  name = "CI"
  slug = "ci"
}`, `resource "authproxy_service_account" "x" {
  name = "CI runner"
  slug = "ci"
}`, map[string]any{"description": "changed in the dashboard"}},
		{"identity provider", "identity-providers", "identityProvider", "authproxy_identity_provider.x",
			`resource "authproxy_identity_provider" "x" {
  name                     = "Okta"
  slug                     = "okta"
  issuer                   = "https://acme.okta.com"
  client_id                = "abc"
  client_secret_wo         = "s3cret-value"
  client_secret_wo_version = 1
}`, `resource "authproxy_identity_provider" "x" {
  name                     = "Okta staff"
  slug                     = "okta"
  issuer                   = "https://acme.okta.com"
  client_id                = "abc"
  client_secret_wo         = "s3cret-value"
  client_secret_wo_version = 1
}`, map[string]any{"description": "changed in the dashboard"}},
		{"MCP server", "mcp-servers", "mcpServer", "authproxy_mcp_server.x",
			`resource "authproxy_mcp_server" "x" {
  name = "Wiki"
  slug = "wiki"
  url  = "https://mcp.example.com/mcp"
}`, `resource "authproxy_mcp_server" "x" {
  name = "Team wiki"
  slug = "wiki"
  url  = "https://mcp.example.com/mcp"
}`, map[string]any{"description": "changed in the dashboard"}},
		{"registered client", "registered-clients", "registeredClient", "authproxy_registered_client.x",
			`resource "authproxy_registered_client" "x" {
  name          = "Desktop"
  slug          = "desktop"
  client_type   = "public"
  redirect_uris = ["https://app.example.com/callback"]
}`, `resource "authproxy_registered_client" "x" {
  name          = "Desktop app"
  slug          = "desktop"
  client_type   = "public"
  redirect_uris = ["https://app.example.com/callback"]
}`, map[string]any{"description": "changed in the dashboard"}},
		{"rate-limit policy", "rate-limit-policies", "rateLimitPolicy", "authproxy_rate_limit_policy.x",
			`resource "authproxy_rate_limit_policy" "x" {
  name                = "Slow"
  slug                = "slow"
  requests_per_minute = 10
}`, `resource "authproxy_rate_limit_policy" "x" {
  name                = "Slower"
  slug                = "slow"
  requests_per_minute = 10
}`, map[string]any{"requestsPerMinute": 5}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t)
			dir := t.TempDir()
			h.apply(dir, c.before)
			slug := c.after[strings.Index(c.after, "slug"):]
			slug = strings.Split(slug, `"`)[1]
			var held map[string]any
			code, out := h.plannedThenChanged(dir, c.after, func() {
				held = h.mustCall(http.MethodPatch, h.path(c.collection+"/"+slug), c.outside)
			})
			refusedAsChanged(t, code, out)
			now := h.mustCall(http.MethodGet, h.path(c.collection+"/"+slug), nil)[c.envelope].(map[string]any)
			was := held[c.envelope].(map[string]any)
			if now["updatedAt"] != was["updatedAt"] || now["name"] != was["name"] {
				t.Fatalf("the refused apply wrote something: %v, then %v", was, now)
			}
			// The next plan shows the other change; applying it is a decision.
			h.apply(dir, c.after)
			if code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false"); code != 0 {
				t.Fatalf("plan after apply isn't empty (%d):\n%s", code, out)
			}
		})
	}
}

// A state written by an older provider has no version until the first refresh: an update that never refreshed still works.
// (Every plan refreshes; -refresh=false is the exception, and after a dashboard change it is refused.)
func TestEndToEndUpdateWithoutRefreshIsRefusedAfterAChange(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	cfg := func(name string) string {
		return `resource "authproxy_service_account" "x" {
  name = "` + name + `"
  slug = "ci"
}`
	}
	h.apply(dir, cfg("CI"))
	writeConfig(t, dir, cfg("CI two"))
	if code, out := h.tf(dir, "apply", "-auto-approve", "-refresh=false", "-input=false"); code != 0 {
		t.Fatalf("without a change, -refresh=false works (%d):\n%s", code, out)
	}
	h.mustCall(http.MethodPatch, h.path("service-accounts/ci"), map[string]any{"description": "by hand"})
	writeConfig(t, dir, cfg("CI three"))
	code, out := h.tf(dir, "apply", "-auto-approve", "-refresh=false", "-input=false")
	refusedAsChanged(t, code, out)
}

func TestEndToEndSiteUpdateNeverUndoesAnUnseenChange(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	cfg := func(maxAge, rules string) string {
		return `resource "authproxy_site" "x" {
  name              = "App"
  slug              = "tf-unseen"
  backend_url       = "https://app.example.com"
  attribute_max_age = ` + maxAge + `
  path_rules        = [` + rules + `]
}`
	}
	health := `{ path = "/health", action = "public" }`
	h.apply(dir, cfg("3600", health))
	site := h.path("sites/tf-unseen")
	get := func() map[string]any { return h.mustCall(http.MethodGet, site, nil)["site"].(map[string]any) }

	// A session setting changed by hand: the apply (of another setting) is refused, naming it.
	code, out := h.plannedThenChanged(dir, cfg("7200", health), func() {
		h.mustCall(http.MethodPatch, site+"/session", map[string]any{"sessionDuration": 600})
	})
	refusedAsChanged(t, code, out)
	if !strings.Contains(out, "session_duration") {
		t.Fatalf("the refusal doesn't name session_duration:\n%s", out)
	}
	if v := get(); v["sessionDuration"] != 600.0 || v["attributeMaxAge"] != 3600.0 {
		t.Fatalf("the refused apply wrote something: %v %v", v["sessionDuration"], v["attributeMaxAge"])
	}
	h.apply(dir, cfg("7200", health))

	// A path rule removed by hand isn't put back unseen.
	code, out = h.plannedThenChanged(dir, cfg("7200", health+`, { path = "/ping", action = "public" }`), func() {
		h.mustCall(http.MethodPatch, site+"/path-rules", map[string]any{"rules": []any{}})
	})
	refusedAsChanged(t, code, out)
	if rules := get()["pathRules"].([]any); len(rules) != 0 {
		t.Fatalf("the removed path rule is back: %v", rules)
	}

	// Somebody made exactly the planned change: nothing is undone, so the apply goes on.
	h.apply(dir, cfg("7200", health))
	code, out = h.plannedThenChanged(dir, cfg("10800", health), func() {
		h.mustCall(http.MethodPatch, site+"/session", map[string]any{"attributeMaxAge": 10800})
	})
	if code != 0 {
		t.Fatalf("the same change made by hand is no conflict (%d):\n%s", code, out)
	}
	// The write of path rules names the revision it was made on.
	h.apply(dir, cfg("10800", ""))
	if req, body := h.lastRequest(http.MethodPatch); !strings.Contains(req, "/path-rules") || body["revision"] == nil {
		t.Fatalf("path rules were written without a revision: %s", req)
	}
}

func TestEndToEndAttachmentAndSettingsNeverUndoAnUnseenChange(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	cfg := func(limit, header, scope, tools string) string {
		return `resource "authproxy_site" "x" {
  name        = "Tools"
  slug        = "tf-unseen-att"
  site_type   = "mcp"
  backend_url = "https://app.example.com"
}
resource "authproxy_rate_limit_policy" "a" {
  name                = "A"
  slug                = "limit-a"
  requests_per_minute = 10
}
resource "authproxy_rate_limit_policy" "b" {
  name                = "B"
  slug                = "limit-b"
  requests_per_minute = 20
}
resource "authproxy_rate_limit_policy" "c" {
  name                = "C"
  slug                = "limit-c"
  requests_per_minute = 30
}
resource "authproxy_site_rate_limit_policy" "x" {
  site   = authproxy_site.x.slug
  scope  = "caller"
  policy = authproxy_rate_limit_policy.` + limit + `.slug
}
resource "authproxy_access_policy" "ops" {
  name  = "Ops"
  slug  = "ops"
  rules = { emails = ["ann@acme.com"] }
}
resource "authproxy_mcp_server" "wiki" {
  name = "Wiki"
  slug = "wiki"
  url  = "https://mcp.example.com/mcp"
}
resource "authproxy_site_mcp_server" "x" {
  site                    = authproxy_site.x.slug
  mcp_server              = authproxy_mcp_server.wiki.slug
  required_scope_override = "` + scope + `"
  tool_rules              = [{ tools = ["` + tools + `"], policies = [authproxy_access_policy.ops.slug] }]
}
resource "authproxy_site_backend_auth" "x" {
  site        = authproxy_site.x.slug
  method      = "shared_secret"
  header_name = "` + header + `"
}
`
	}
	h.apply(dir, cfg("a", "X-One", "read", "delete_*"))
	site := h.path("sites/tf-unseen-att")

	code, out := h.plannedThenChanged(dir, cfg("b", "X-One", "read", "delete_*"), func() {
		h.mustCall(http.MethodPost, site+"/rate-limit-policies/attach", map[string]any{"scope": "caller", "policy": "limit-c"})
	})
	refusedAsChanged(t, code, out)

	h.apply(dir, cfg("a", "X-One", "read", "delete_*"))
	code, out = h.plannedThenChanged(dir, cfg("a", "X-Two", "read", "delete_*"), func() {
		h.mustCall(http.MethodPatch, site+"/backend-auth", map[string]any{"method": "none"})
	})
	refusedAsChanged(t, code, out)

	// Tool rules somebody widened by hand (another tool restricted) aren't dropped by a change of the scope.
	h.apply(dir, cfg("a", "X-One", "read", "delete_*"))
	code, out = h.plannedThenChanged(dir, cfg("a", "X-One", "write", "delete_*"), func() {
		h.mustCall(http.MethodPatch, site+"/mcp-servers/tool-rules", map[string]any{"mcpServer": "wiki",
			"toolRules": []any{map[string]any{"tools": []any{"*"}, "policies": []any{"ops"}}}})
	})
	refusedAsChanged(t, code, out)
	if !strings.Contains(out, "tool_rules") {
		t.Fatalf("the refusal doesn't name tool_rules:\n%s", out)
	}

	// Detached by hand between the plan and the apply: not attached again unseen.
	h.apply(dir, cfg("a", "X-One", "read", "delete_*"))
	code, out = h.plannedThenChanged(dir, cfg("a", "X-One", "write", "delete_*"), func() {
		h.mustCall(http.MethodPost, site+"/mcp-servers/detach", map[string]any{"mcpServer": "wiki"})
	})
	refusedAsChanged(t, code, out)

	h.apply(dir, cfg("a", "X-One", "read", "delete_*"))
	h.apply(dir, cfg("a", "X-One", "read", "drop_*"))
	if req, body := h.lastRequest(http.MethodPatch); !strings.Contains(req, "/tool-rules") || body["revision"] == nil {
		t.Fatalf("tool rules were written without a revision: %s", req)
	}
}
