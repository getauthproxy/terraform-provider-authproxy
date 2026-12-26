package provider

import (
	"net/http"
	"strings"
	"testing"
)

// Findings of an independent review of the guardrails, custom domain, branding and attachment settings.

func (h *harness) guardrails() []any {
	return h.mustCall(http.MethodGet, h.path("sites/tf-gateway/mcp-servers/guardrails?mcpServer=wiki"), nil)["guardrails"].([]any)
}

func (h *harness) setGuardrails(list ...any) {
	h.mustCall(http.MethodPatch, h.path("sites/tf-gateway/mcp-servers/guardrails"),
		map[string]any{"mcpServer": "wiki", "guardrails": list, "confirm": "tf-gateway"})
}

const enforcedCards = `{ name = "A", mode = "enforce", tools = ["*"], refuse = ["card"] }`

// AuthProxy keeps guardrails with the attachment: replacing it in one apply must not drop them.
func TestEndToEndReplacedAttachmentKeepsItsGuardrails(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	h.apply(dir, guardrailConfig(enforcedCards))
	from := len(h.rec.requests)
	if code, out := h.tf(dir, "apply", "-auto-approve", "-input=false", "-replace=authproxy_site_mcp_server.x"); code != 0 {
		t.Fatalf("replace (%d):\n%s", code, out)
	}
	if got := h.guardrails(); len(got) != 1 || got[0].(map[string]any)["mode"] != "enforce" {
		t.Fatalf("guardrails after the replacement: %v", got)
	}
	// Given back before the server serves: attach (disabled), guardrails, attach (enabled).
	var order []string
	for i, r := range h.rec.requests[from:] {
		switch {
		case strings.Contains(r, "/mcp-servers/attach"):
			order = append(order, map[bool]string{true: "on", false: "off"}[h.rec.bodies[from+i]["enabled"] == true])
		case strings.HasPrefix(r, "PATCH") && strings.Contains(r, "/guardrails"):
			order = append(order, "guardrails")
		}
	}
	if got := strings.Join(order, " "); got != "off guardrails on" {
		t.Fatalf("order: %s", got)
	}
	h.planIsEmpty(dir)
}

// The dashboard writes sets in its own order: the same guardrail sent in another one would be a change to confirm.
func TestEndToEndGuardrailsKeepTheDashboardsOrder(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	h.apply(dir, gateway(""))
	h.setGuardrails(map[string]any{"name": "S", "mode": "enforce", "tools": []any{"*"}, "hide": []any{"token", "password"}, "also": []any{"prompt", "event"}})
	const same = `{ name = "S", mode = "enforce", tools = ["*"], hide = ["password", "token"], also = ["event", "prompt"] }`
	writeConfig(t, dir, guardrailConfig(same))
	if code, out := h.tf(dir, "import", "authproxy_site_mcp_guardrails.x", h.org+"/tf-gateway/wiki"); code != 0 {
		t.Fatalf("import (%d):\n%s", code, out)
	}
	h.planIsEmpty(dir)
	h.apply(dir, guardrailConfig(same+`, { name = "T", tools = ["*"], refuse = ["card"] }`))
	_, body := h.lastRequest(http.MethodPatch)
	sent := body["guardrails"].([]any)[0].(map[string]any)
	if hide := sent["hide"].([]any); hide[0] != "token" || sent["also"].([]any)[0] != "prompt" || body["confirm"] != nil {
		t.Fatalf("sent %v", body)
	}
	h.planIsEmpty(dir)
}

// A value known only after the apply must not take the warnings out of the plan.
func TestEndToEndWeakeningWarnsWithUnknownValues(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	const y = "\nresource \"terraform_data\" \"y\" {}\n"
	warns := func(cfg, want string) {
		t.Helper()
		writeConfig(t, dir, cfg+y)
		if code, out := h.tf(dir, "plan", "-input=false"); code != 0 || !strings.Contains(oneLine(out), want) {
			t.Fatalf("want %q (%d):\n%s", want, code, out)
		}
	}
	h.apply(dir, guardrailConfig(enforcedCards+`, { name = "B", tools = ["x"], limits = [{ argument = "n", min = 0, max = 1 }] }`))
	warns(guardrailConfig(`{ name = "B", tools = ["x"], limits = [{ argument = "n", one_of = [terraform_data.y.id] }] }`), "after the apply): A.")
	warns(guardrailConfig(`{ name = "A", mode = "enforce", tools = [terraform_data.y.id], refuse = ["card"] }`), "after the apply): A.")
	h.apply(dir, gateway(`  tool_rules = [{ tools = ["delete_*"], confirm = "caller" }]`))
	warns(gateway(`  tool_rules = terraform_data.y.id == "x" ? [{ tools = ["a"], confirm = "caller" }] : []`), "People may no longer be asked to confirm")
}

// A module's optional arguments are unknown in `terraform validate`: they may turn out null, so they are no conflict.
func TestEndToEndOptionalModuleArgumentsValidate(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	variables := ""
	for name, typ := range map[string]string{"set": "set(string)", "list": "list(string)", "number": "number", "text": "string",
		"clients": "object({ registered = optional(set(string)), hosts = optional(set(string)) })", "in": "object({ in = optional(set(string)), not_in = optional(set(string)) })",
		"rules": "object({ emails = optional(set(string)) })"} {
		variables += "variable \"" + name + "\" {\n  type    = " + typ + "\n  default = null\n}\n"
	}
	policy := func(rules string) string {
		return "resource \"authproxy_access_policy\" \"p\" {\n  name  = \"P\"\n  rules = " + rules + "\n}"
	}
	for name, cfg := range map[string]string{
		"refuse or hide": guardrailConfig(`{ name = "a", tools = ["x"], refuse = ["card"], hide = var.set, also = var.set }`),
		"limits":         guardrailConfig(`{ name = "a", tools = ["x"], limits = [{ argument = "n", max = 1, one_of = var.list }, { argument = "m", max = var.number, one_of = ["a"] }] }`),
		"confirm":        gateway(`  tool_rules = [{ kinds = ["prompt"], tools = ["x"], policies = [authproxy_access_policy.ops.slug], confirm = var.text, uris = var.list }]`),
		"clients":        policy(`{ emails = ["a@acme.com"], clients = var.clients, countries = var.in }`),
	} {
		writeConfig(t, dir, variables+cfg)
		if code, out := h.tf(dir, "validate"); code != 0 {
			t.Errorf("%s: validate (%d):\n%s", name, code, out)
		}
		if code, out := h.tf(dir, "plan", "-input=false"); code != 0 {
			t.Errorf("%s: plan (%d):\n%s", name, code, out)
		}
	}
	writeConfig(t, dir, variables+policy("var.rules"))
	if code, out := h.tf(dir, "validate"); code != 0 {
		t.Errorf("rules: validate (%d):\n%s", code, out)
	}
}

func TestEndToEndLogoAddedInTheDashboard(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	cfg := partSite("web", "resource \"authproxy_site_branding\" \"x\" {\n  site = authproxy_site.x.slug\n  name = \"Bakery\"\n}")
	h.apply(dir, cfg)
	h.mustCall(http.MethodPatch, h.path("sites/tf-parts/branding"), map[string]any{"logo": logoOne})
	if code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false"); code != 2 || !strings.Contains(out, "- logo_path") {
		t.Fatalf("the plan hides the logo (%d):\n%s", code, out)
	}
	h.apply(dir, cfg)
	h.planIsEmpty(dir)
	if b := h.mustCall(http.MethodGet, h.path("sites/tf-parts/branding"), nil)["branding"].(map[string]any); b["logo"] != nil || b["name"] != "Bakery" {
		t.Fatalf("branding: %v", b)
	}
}

// setDomain: the domain as the outside world leaves it.
func (h *harness) setDomain(status string, primary bool) {
	h.t.Helper()
	if !h.contract {
		p := h.api.siteMap["tf-parts"].parts
		p.domain["status"], p.domain["primary"] = status, primary
		return
	}
	if !h.sql("UPDATE custom_domains SET status = '" + status + "', cert_state = 'ok', dns_bad_reads = 0 WHERE hostname = 'admin.tf-parts.example.com'") {
		h.t.Skip("contract mode without AUTHPROXY_CONTRACT_SQL")
	}
	if status == "active" {
		h.mustCall(http.MethodPost, h.path("sites/tf-parts/custom-domain/primary"), map[string]any{"primary": primary})
	}
}

// A main address that broke can be left through Terraform, although it isn't active; and a switch is always announced.
func TestEndToEndBrokenMainAddressCanBeLeft(t *testing.T) {
	h := newHarness(t)
	h.env = append(h.env, "AUTHPROXY_TF_TEST_POLL_MS=61000")
	dir := t.TempDir()
	primary := func() any {
		return h.mustCall(http.MethodGet, h.path("sites/tf-parts/custom-domain"), nil)["customDomain"].(map[string]any)["primary"]
	}
	h.apply(dir, domainConfig(""))
	h.setDomain("active", true)
	// Made the main address by hand: creating the activation with the default would switch it back.
	writeConfig(t, dir, domainConfig(activation("")))
	if code, out := h.tf(dir, "plan", "-input=false"); code != 0 || !strings.Contains(out, "Everyone signs in again") {
		t.Fatalf("no warning (%d):\n%s", code, out)
	}
	h.apply(dir, domainConfig(activation("  primary = true")))
	h.planIsEmpty(dir)

	if !h.contract {
		h.api.siteMap["tf-parts"].parts.domainAfter = -1
	}
	h.setDomain("moved", true)
	if code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false"); code != 2 || !strings.Contains(oneLine(out), `AuthProxy says "moved"`) {
		t.Fatalf("a broken domain (%d):\n%s", code, out)
	}
	writeConfig(t, dir, domainConfig(activation("  primary = false")))
	if code, out := h.tf(dir, "apply", "-auto-approve", "-input=false"); code == 0 || !strings.Contains(oneLine(out), "isn't active after 1m0s") {
		t.Fatalf("the wait (%d):\n%s", code, out)
	}
	if primary() != false {
		t.Fatal("primary = false wasn't applied before the wait")
	}
	h.apply(dir, domainConfig(""))
}

// Events go off before the rule that narrowed them does.
func TestEndToEndEventsGoOffFirst(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	h.apply(dir, gateway("  events = true\n  tool_rules = [{ kinds = [\"event\"], tools = [\"*\"], policies = [authproxy_access_policy.ops.slug] }]"))
	from := len(h.rec.requests)
	h.apply(dir, gateway("  events = false"))
	var patches []string
	for _, r := range h.rec.requests[from:] {
		if strings.HasPrefix(r, "PATCH") {
			path, _, _ := strings.Cut(r, "?")
			patches = append(patches, path[strings.LastIndex(path, "/")+1:])
		}
	}
	if strings.Join(patches, " ") != "events tool-rules" {
		t.Fatalf("order: %v", patches)
	}
	h.planIsEmpty(dir)
}
