package provider

import (
	"net/http"
	"strings"
	"testing"
)

// planIsEmpty: a plan after an apply has nothing to do.
func (h *harness) planIsEmpty(dir string) {
	h.t.Helper()
	if code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false"); code != 0 {
		h.t.Fatalf("plan after apply isn't empty (%d):\n%s", code, out)
	}
}

func (h *harness) heldSite(slug string) map[string]any {
	h.t.Helper()
	return h.mustCall(http.MethodGet, h.path("sites/"+slug), nil)["site"].(map[string]any)
}

// The app behind a site and the address it sees: set, changed, removed; not configured, they stay as the dashboard set them.
func TestEndToEndSiteAppAndAppAddress(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	cfg := func(extra string) string {
		return `resource "authproxy_site" "x" {
  name        = "Grafana"
  slug        = "tf-app"
  backend_url = "https://grafana.example.com"
` + extra + `
}`
	}
	h.apply(dir, cfg("  app = \"grafana\"\n  app_address = \"backend\"\n  identity_assertion = { method = \"signed_jwt\", algorithm = \"ES256\" }"))
	h.planIsEmpty(dir)
	if v := h.heldSite("tf-app"); v["app"] != "grafana" || v["appAddress"] != "backend" || v["identityAssertionMethod"] != "signed_jwt" {
		t.Fatalf("app %v, address %v, assertion %v", v["app"], v["appAddress"], v["identityAssertionMethod"])
	}
	h.apply(dir, cfg("  app = \"metabase\"\n  app_address = \"site\"\n  identity_assertion = { method = \"none\" }"))
	h.planIsEmpty(dir)
	// Left out: nothing is written, also when the dashboard changes them.
	h.apply(dir, cfg(""))
	h.mustCall(http.MethodPatch, h.path("sites/tf-app/app"), map[string]any{"app": "gitea"})
	h.planIsEmpty(dir)
	h.apply(dir, cfg("  session_refresh = false"))
	if v := h.heldSite("tf-app"); v["app"] != "gitea" || v["appAddress"] != "site" {
		t.Fatalf("not configured, but changed: app %v, address %v", v["app"], v["appAddress"])
	}
	h.apply(dir, cfg("  app = \"none\""))
	h.planIsEmpty(dir)
	if v, there := h.heldSite("tf-app")["app"]; there {
		t.Fatalf("app = none left %v", v)
	}
	// A change by hand shows in the plan when it is configured.
	h.mustCall(http.MethodPatch, h.path("sites/tf-app/app"), map[string]any{"app": "gitea"})
	if code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false"); code != 2 || !strings.Contains(out, `"gitea" -> "none"`) {
		t.Fatalf("drift of app (%d):\n%s", code, out)
	}
	for extra, want := range map[string]string{
		"  app = \"Grafana!\"":  "an app's key",
		"  app_address = \"x\"": "must be one of backend, site",
	} {
		writeConfig(t, dir, cfg(extra))
		if code, out := h.tf(dir, "plan", "-input=false"); code == 0 || !strings.Contains(oneLine(out), want) {
			t.Fatalf("%s: want %q (%d):\n%s", extra, want, code, out)
		}
	}
	writeConfig(t, dir, `resource "authproxy_site" "x" {
  name        = "Laptop"
  slug        = "tf-app"
  tunnel      = {}
  app_address = "site"
}`)
	if code, out := h.tf(dir, "plan", "-input=false"); code == 0 || !strings.Contains(out, "--host-header") {
		t.Fatalf("app_address with a tunnel (%d):\n%s", code, out)
	}
}

func gateway(rest string) string {
	return `resource "authproxy_site" "x" {
  name        = "Gateway"
  slug        = "tf-gateway"
  site_type   = "mcp"
  backend_url = "https://app.example.com/mcp"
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
  site       = authproxy_site.x.slug
  mcp_server = authproxy_mcp_server.wiki.slug
` + rest + `
}`
}

func attached(site map[string]any) map[string]any {
	return site["mcpServers"].([]any)[0].(map[string]any)
}

// Confirmed calls, event rules, the change guard and events of one attached server.
func TestEndToEndSiteMCPServerGuardEventsAndConfirm(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	all := gateway(`  tool_guard = "watch"
  events     = true
  tool_rules = [
    { tools = ["delete_*"], confirm = "caller" },
    { tools = ["export_*"], policies = [authproxy_access_policy.ops.slug], confirm = "caller" },
    { kinds = ["event"], tools = ["page_*"], policies = [authproxy_access_policy.ops.slug] },
    { kinds = ["resource"], uris = ["file:///secret/"], policies = [authproxy_access_policy.ops.slug] },
  ]`)
	h.apply(dir, all)
	h.planIsEmpty(dir)
	a := attached(h.heldSite("tf-gateway"))
	if a["toolGuard"] != "watch" || a["events"] != true || a["attachmentEnabled"] != true || len(a["toolRules"].([]any)) != 4 {
		t.Fatalf("attached: %v", a)
	}
	if h.api != nil {
		// Attached disabled, enabled only once everything is set.
		var order []string
		for _, r := range h.rec.requests {
			if f := strings.Fields(r); strings.Contains(f[1], "/sites/tf-gateway/mcp-servers/") {
				order = append(order, strings.TrimSuffix(f[1][strings.LastIndex(f[1], "/")+1:], "?"))
			}
		}
		if got := strings.Join(order, " "); got != "attach tool-rules tool-guard events attach" {
			t.Fatalf("order of the writes: %s", got)
		}
	}

	// Left out, the guard and events stay; the rules are the whole list, so dropping a confirmation warns, and goes through.
	writeConfig(t, dir, gateway(`  tool_rules = [{ tools = ["delete_*"], policies = [authproxy_access_policy.ops.slug] }]`))
	if code, out := h.tf(dir, "plan", "-input=false"); code != 0 || !strings.Contains(out, "People may no longer be asked to confirm tool calls") {
		t.Fatalf("no warning about the confirmation (%d):\n%s", code, out)
	}
	if code, out := h.tf(dir, "apply", "-auto-approve", "-input=false"); code != 0 {
		t.Fatalf("dropping a confirmation (%d):\n%s", code, out)
	}
	h.planIsEmpty(dir)
	a = attached(h.heldSite("tf-gateway"))
	if a["toolGuard"] != "watch" || a["events"] != true || a["toolRules"].([]any)[0].(map[string]any)["confirm"] != nil {
		t.Fatalf("after leaving them out: %v", a)
	}

	// Changed by hand: in the plan when configured.
	h.apply(dir, gateway("  tool_guard = \"hold\"\n  events = false"))
	h.planIsEmpty(dir)
	h.mustCall(http.MethodPatch, h.path("sites/tf-gateway/mcp-servers/tool-guard"), map[string]any{"mcpServer": "wiki", "mode": "off"})
	if code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false"); code != 2 || !strings.Contains(out, `"off" -> "hold"`) {
		t.Fatalf("drift of the guard (%d):\n%s", code, out)
	}
	h.apply(dir, gateway("  enabled = false\n  tool_guard = \"off\"\n  events = true"))
	h.planIsEmpty(dir)
}

// A rule written in the dashboard with confirm is read, imported and kept.
func TestEndToEndConfirmRuleFromTheDashboard(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	h.apply(dir, gateway(""))
	h.mustCall(http.MethodPatch, h.path("sites/tf-gateway/mcp-servers/tool-rules"), map[string]any{"mcpServer": "wiki",
		"toolRules": []any{map[string]any{"tools": []any{"delete_*"}, "confirm": "caller"}}})
	if code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false"); code != 2 || !strings.Contains(out, "confirm") {
		t.Fatalf("(%d):\n%s", code, out)
	}
	h.apply(dir, gateway(`  tool_rules = [{ tools = ["delete_*"], confirm = "caller" }]`))
	h.planIsEmpty(dir)
}

func TestEndToEndToolRuleConfirmChecksInThePlan(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	for rule, want := range map[string]string{
		`{ tools = ["x"] }`: "or confirm =",
		`{ kinds = ["event"], tools = ["x"], confirm = "caller" }`: "only tool calls can be confirmed",
		`{ tools = ["x"], confirm = "owner" }`:                     "must be one of caller",
		`{ kinds = ["event"], policies = ["ops"] }`:                "event names",
	} {
		writeConfig(t, dir, gateway("  tool_rules = ["+rule+"]"))
		if code, out := h.tf(dir, "plan", "-input=false"); code == 0 || !strings.Contains(oneLine(out), want) {
			t.Fatalf("%s: want %q (%d):\n%s", rule, want, code, out)
		}
	}
}

// The guard refused on a new attachment (switched off on the deployment): nothing stays half attached.
func TestEndToEndToolGuardRefusedOnCreateLeavesNothing(t *testing.T) {
	h := newHarness(t)
	h.skipInContract("the deployment's TOOL_GUARD switch")
	h.api.toolGuardOff = true
	dir := t.TempDir()
	writeConfig(t, dir, gateway(`  tool_guard = "hold"`))
	if code, out := h.tf(dir, "apply", "-auto-approve", "-input=false"); code == 0 || !strings.Contains(oneLine(out), "attached disabled, then detached") {
		t.Fatalf("(%d):\n%s", code, out)
	}
	if n := len(h.heldSite("tf-gateway")["mcpServers"].([]any)); n != 0 {
		t.Fatalf("%d servers still attached", n)
	}
	// On an update, what passed is in the state and the rest stays in the plan.
	h.apply(dir, gateway(""))
	writeConfig(t, dir, gateway("  tool_guard = \"hold\"\n  tool_rules = [{ tools = [\"a\"], confirm = \"caller\" }]"))
	if code, out := h.tf(dir, "apply", "-auto-approve", "-input=false"); code == 0 {
		t.Fatalf("the refused guard passed:\n%s", out)
	}
	h.api.toolGuardOff = false
	_, out := h.tf(dir, "plan", "-refresh=false", "-input=false")
	if !strings.Contains(out, "tool_guard") || strings.Contains(out, "confirm") {
		t.Fatalf("the plan after a half-failed update:\n%s", out)
	}
}

// Conditions on the app a request comes from.
func TestEndToEndAccessPolicyClients(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	cfg := func(rules string) string {
		return `resource "authproxy_registered_client" "portal" {
  name          = "Portal"
  slug          = "portal"
  client_type   = "confidential"
  redirect_uris = ["https://portal.example.com/cb"]
}
resource "authproxy_access_policy" "x" {
  name  = "Apps"
  slug  = "apps"
  rules = {
    domains = ["acme.com"]
` + rules + `
  }
}`
	}
	h.apply(dir, cfg(`    clients = { registered = [authproxy_registered_client.portal.slug], hosts = ["claude.ai"] }`))
	h.planIsEmpty(dir)
	view := func() any {
		return h.mustCall(http.MethodGet, h.path("access-policies/apps"), nil)["accessPolicy"].(map[string]any)["rules"].(map[string]any)["clients"]
	}
	if c, _ := view().(map[string]any); c == nil || len(c["registered"].([]any)) != 1 || c["hosts"].([]any)[0] != "claude.ai" {
		t.Fatalf("clients: %v", view())
	}
	if code, out := h.tf(dir, "state", "rm", "authproxy_access_policy.x"); code != 0 {
		t.Fatal(out)
	}
	if code, out := h.tf(dir, "import", "authproxy_access_policy.x", h.org+"/apps"); code != 0 {
		t.Fatal(out)
	}
	h.planIsEmpty(dir)
	h.apply(dir, cfg(`    clients = { hosts = ["claude.ai", "chatgpt.com"] }`))
	h.planIsEmpty(dir)
	h.apply(dir, cfg(""))
	h.planIsEmpty(dir)
	if view() != nil {
		t.Fatalf("the condition is still there: %v", view())
	}
	for rules, want := range map[string]string{
		`    clients = {}`: "at least one registered client or website",
		"    clients = { hosts = [\"claude.ai\"] }\n    service_accounts = [\"ci\"]": "use two policies",
		`    clients = { hosts = ["Claude.ai"] }`:                                    "must be lowercase",
	} {
		writeConfig(t, dir, cfg(rules))
		if code, out := h.tf(dir, "plan", "-input=false"); code == 0 || !strings.Contains(oneLine(out), want) {
			t.Fatalf("%s: want %q (%d):\n%s", rules, want, code, out)
		}
	}
}
