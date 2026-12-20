package provider

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
)

// Path rules on authproxy_site (ADR-046 §4): one write of the whole list; AuthProxy's normal form (a public path without
// its trailing /, upper-case methods, GET by default) is no diff.
func TestEndToEndSitePathRules(t *testing.T) {
	h := newHarness(t)
	slug := testSiteSlug(t, "s")
	dir := t.TempDir()
	rules := fmt.Sprintf(`
  public_requests_per_minute = 60
  path_rules = [
    { path = "/health/", action = "public" },
    { path = "/hooks", action = "public", methods = ["POST"], ip = { in = ["192.0.2.0/24"] } },
    { path = "/admin", action = "restrict", policies = [%q] },
  ]`, slug+"-access")
	m := h.mark()
	h.apply(dir, siteConfig(slug, slug, rules))
	if got := strings.Join(h.writesSince(m, slug), ","); got != "PATCH path-rules" {
		t.Fatalf("writes: %s", got)
	}
	_, b := h.lastRequest("PATCH")
	if b["publicRequestsPerMinute"] != float64(60) {
		t.Fatalf("body: %v", b)
	}
	view := h.siteView(slug)
	got, _ := view["pathRules"].([]any)
	if len(got) != 3 || got[0].(map[string]any)["path"] != "/health" || fmt.Sprint(got[0].(map[string]any)["methods"]) != "[GET]" ||
		view["publicRequestsPerMinute"] != float64(60) {
		t.Fatalf("view: %v", view)
	}
	h.noChanges(dir, "after the rules (AuthProxy's normal form)")

	// Changed in the dashboard: the plan puts them back.
	h.mustCall(http.MethodPatch, h.path("sites/"+slug+"/path-rules"), map[string]any{"rules": []any{}})
	if code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false"); code != 2 || !strings.Contains(out, "path_rules") {
		t.Fatalf("want the drift (%d):\n%s", code, out)
	}
	h.apply(dir, siteConfig(slug, slug, rules))
	h.noChanges(dir, "after putting them back")

	// Removed from the configuration: none, and the default limit.
	m = h.mark()
	h.apply(dir, siteConfig(slug, slug, ""))
	if got := strings.Join(h.writesSince(m, slug), ","); got != "PATCH path-rules" {
		t.Fatalf("writes: %s", got)
	}
	if v := h.siteView(slug); len(v["pathRules"].([]any)) != 0 || v["publicRequestsPerMinute"] != float64(120) {
		t.Fatalf("view: %v", v)
	}
	h.noChanges(dir, "without rules")
}

// To mcp (no path rules there): the rules are removed before the type; from mcp, the type comes first.
func TestEndToEndSitePathRulesAndTheType(t *testing.T) {
	h := newHarness(t)
	slug := testSiteSlug(t, "s")
	dir := t.TempDir()
	rules := `
  path_rules = [{ path = "/health", action = "public" }]`
	h.apply(dir, siteOn(slug, "api", "https://backend.example.com", rules))
	m := h.mark()
	h.apply(dir, siteOn(slug, "mcp", "https://backend.example.com", ""))
	if got := strings.Join(h.writesSince(m, slug), ","); got != "PATCH path-rules,PATCH type" {
		t.Fatalf("writes: %s", got)
	}
	h.noChanges(dir, "on mcp")
	m = h.mark()
	h.apply(dir, siteOn(slug, "api", "https://backend.example.com", rules))
	if got := strings.Join(h.writesSince(m, slug), ","); got != "PATCH type,PATCH path-rules" {
		t.Fatalf("writes: %s", got)
	}
	h.noChanges(dir, "back on api")
}

func TestEndToEndSitePathRulesChecksInThePlan(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	for _, c := range []struct{ config, want string }{
		{siteOn("a-site", "mcp", "https://b.example.com", `
  path_rules = [{ path = "/health", action = "public" }]`), "Path rules are for web and api sites"},
		{siteConfig("a-site", "A", `
  path_rules = [{ path = "/admin", action = "restrict", ip = { in = ["192.0.2.0/24"] } }]`), "Only a public rule"},
		{siteConfig("a-site", "A", `
  path_rules = [{ path = "/admin", action = "restrict" }]`), "needs policies"},
		{siteConfig("a-site", "A", `
  path_rules = [{ path = "/health", action = "public", policies = ["staff"] }]`), "Only a restrict rule"},
		{siteConfig("a-site", "A", `
  path_rules = [{ path = "/health", action = "public", country = { in = ["FR"], not_in = ["DE"] } }]`), "in or not_in"},
		{siteOn("a-site", "api", "https://b.example.com/v1", `
  path_rules = [{ path = "/v1/admin", action = "restrict", policies = ["staff"] }]`), "relative to the backend base path"},
	} {
		writeConfig(t, dir, c.config)
		if code, out := h.tf(dir, "plan", "-input=false"); code == 0 || !strings.Contains(flat(out), c.want) {
			t.Fatalf("want %q (%d):\n%s", c.want, code, out)
		}
	}
}

// Tool rules on authproxy_site_mcp_server (ADR-046 §5): keyed by the server (a new attachment is enabled after them); [] / not set
// removes them; AuthProxy's defaults (kinds ["tool"]) are no diff.
func TestEndToEndSiteMCPServerToolRules(t *testing.T) {
	h := newHarness(t)
	site := h.newSite("mcp", "mcp")
	dir := t.TempDir()
	rules := func(r string) string { return "\n  tool_rules = [" + r + "]" }
	staff := site + "-access"
	first := rules(fmt.Sprintf(`{ tools = ["*"], except = ["search"], policies = [%q] }`, staff))
	m := h.mark()
	h.apply(dir, mcpAttachConfig(site, first))
	if got := strings.Join(h.writesSince(m, site), ","); got != "POST mcp-servers/attach,PATCH mcp-servers/tool-rules,POST mcp-servers/attach" {
		t.Fatalf("writes: %s", got)
	}
	_, b := h.lastRequest("PATCH")
	if b["mcpServer"] != "tf-att-wiki" {
		t.Fatalf("body: %v", b)
	}
	h.noChanges(dir, "after create")
	attached := func() map[string]any {
		for _, e := range h.siteView(site)["mcpServers"].([]any) {
			if e.(map[string]any)["slug"] == "tf-att-wiki" {
				return e.(map[string]any)
			}
		}
		return nil
	}
	if r, _ := attached()["toolRules"].([]any); len(r) != 1 {
		t.Fatalf("view: %v", attached())
	}

	// Changed: the rules, then the attach (enabled).
	m = h.mark()
	h.apply(dir, mcpAttachConfig(site, rules(fmt.Sprintf(`{ kinds = ["tool", "prompt"], tools = ["delete_*"], policies = [%q] }`, staff))))
	if got := strings.Join(h.writesSince(m, site), ","); got != "PATCH mcp-servers/tool-rules,POST mcp-servers/attach" {
		t.Fatalf("writes: %s", got)
	}
	h.noChanges(dir, "after the change")

	// Changed in the dashboard: drift.
	h.mustCall(http.MethodPatch, h.path("sites/"+site+"/mcp-servers/tool-rules"), map[string]any{"mcpServer": "tf-att-wiki", "toolRules": nil})
	if code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false"); code != 2 || !strings.Contains(out, "tool_rules") {
		t.Fatalf("want the drift (%d):\n%s", code, out)
	}

	// Removed from the configuration: cleared.
	h.apply(dir, mcpAttachConfig(site, first))
	m = h.mark()
	h.apply(dir, mcpAttachConfig(site, ""))
	if got := strings.Join(h.writesSince(m, site), ","); got != "PATCH mcp-servers/tool-rules,POST mcp-servers/attach" {
		t.Fatalf("writes: %s", got)
	}
	if r := attached()["toolRules"]; r != nil {
		t.Fatalf("view: %v", attached())
	}
	h.noChanges(dir, "without rules")
}

// Tool rules refused right after the attach (an unknown policy): the server is detached again and nothing is kept, so
// the next apply attaches afresh instead of replacing a tainted attachment.
func TestEndToEndSiteMCPServerToolRulesRefusedAfterAttach(t *testing.T) {
	h := newHarness(t)
	site := h.newSite("mcp", "mcp")
	dir := t.TempDir()
	writeConfig(t, dir, mcpAttachConfig(site, `
  tool_rules = [{ tools = ["*"], policies = ["tf-no-such-policy"] }]`))
	code, out := h.tf(dir, "apply", "-auto-approve", "-input=false")
	h.applied[dir] = true
	if code == 0 || !strings.Contains(flat(out), "attached disabled, then detached") || !strings.Contains(flat(out), "tf-no-such-policy") {
		t.Fatalf("want the refusal and the detach (%d):\n%s", code, out)
	}
	for _, e := range h.siteView(site)["mcpServers"].([]any) {
		if e.(map[string]any)["slug"] == "tf-att-wiki" {
			t.Fatalf("still attached: %v", e)
		}
	}
	if _, list := h.tf(dir, "state", "list"); strings.Contains(list, "authproxy_site_mcp_server") {
		t.Fatalf("the attachment is in state: %q", list)
	}
}

// writesWithEnabled: the site writes since a point, an attach followed by the `enabled` it sent ("POST
// mcp-servers/attach enabled=false").
func (h *harness) writesWithEnabled(i int, slug string) string {
	h.rec.mu.Lock()
	reqs, bodies := append([]string{}, h.rec.requests[i:]...), append([]map[string]any{}, h.rec.bodies[i:]...)
	h.rec.mu.Unlock()
	prefix := h.path("sites/" + slug)
	var out []string
	for j, r := range reqs {
		method, p, _ := strings.Cut(strings.SplitN(r, " {", 2)[0], " ")
		if method == http.MethodGet || !strings.HasPrefix(p, prefix) {
			continue
		}
		p = strings.SplitN(strings.TrimPrefix(strings.TrimPrefix(p, prefix), "/"), "?", 2)[0]
		w := method + " " + p
		if strings.HasSuffix(p, "/attach") {
			w += fmt.Sprintf(" enabled=%v", bodies[j]["enabled"])
		}
		out = append(out, w)
	}
	return strings.Join(out, ",")
}

func (h *harness) attachedWiki(site string) map[string]any {
	h.t.Helper()
	for _, e := range h.siteView(site)["mcpServers"].([]any) {
		if e.(map[string]any)["slug"] == "tf-att-wiki" {
			return e.(map[string]any)
		}
	}
	return nil
}

// R1 (#12 review): an attachment never serves its tools unrestricted. Create with tool rules: attached disabled, the
// rules, then enabled. Update: the rules before the attach that enables or widens it; a disable before the rules.
func TestEndToEndToolRulesAreWrittenBeforeTheAttachmentServes(t *testing.T) {
	h := newHarness(t)
	site := h.newSite("mcp", "mcp")
	dir := t.TempDir()
	staff := site + "-access"
	rule := func(tool string) string {
		return fmt.Sprintf("\n  tool_rules = [{ tools = [%q], policies = [%q] }]", tool, staff)
	}

	m := h.mark()
	h.apply(dir, mcpAttachConfig(site, rule("delete_*")))
	if got := h.writesWithEnabled(m, site); got != "POST mcp-servers/attach enabled=false,PATCH mcp-servers/tool-rules,POST mcp-servers/attach enabled=true" {
		t.Fatalf("create: %s", got)
	}
	if a := h.attachedWiki(site); a["attachmentEnabled"] != true || len(a["toolRules"].([]any)) != 1 {
		t.Fatalf("view: %v", a)
	}
	h.noChanges(dir, "after create")

	// Disabled with new rules: the disable first.
	m = h.mark()
	h.apply(dir, mcpAttachConfig(site, "\n  enabled = false"+rule("drop_*")))
	if got := h.writesWithEnabled(m, site); got != "POST mcp-servers/attach enabled=false,PATCH mcp-servers/tool-rules" {
		t.Fatalf("disable: %s", got)
	}
	// Enabled with new rules: the rules first.
	m = h.mark()
	h.apply(dir, mcpAttachConfig(site, rule("delete_*")))
	if got := h.writesWithEnabled(m, site); got != "PATCH mcp-servers/tool-rules,POST mcp-servers/attach enabled=true" {
		t.Fatalf("enable: %s", got)
	}
	h.noChanges(dir, "after the updates")
}

// R1: an update that enables the attachment and sets rules AuthProxy refuses leaves it disabled and without rules
// (the attach is never sent), and the next plan still shows both changes.
func TestEndToEndToolRulesRefusedOnUpdateLeaveTheAttachmentDisabled(t *testing.T) {
	h := newHarness(t)
	site := h.newSite("mcp", "mcp")
	dir := t.TempDir()
	h.apply(dir, mcpAttachConfig(site, "\n  enabled = false"))
	writeConfig(t, dir, mcpAttachConfig(site, `
  tool_rules = [{ tools = ["*"], policies = ["tf-no-such-policy"] }]`))
	m := h.mark()
	if code, out := h.tf(dir, "apply", "-auto-approve", "-input=false"); code == 0 || !strings.Contains(flat(out), "tf-no-such-policy") {
		t.Fatalf("want the refusal (%d):\n%s", code, out)
	}
	if got := h.writesWithEnabled(m, site); strings.Contains(got, "attach") {
		t.Fatalf("writes: %s", got)
	}
	if a := h.attachedWiki(site); a["attachmentEnabled"] != false || a["toolRules"] != nil {
		t.Fatalf("view: %v", a)
	}
	if code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false", "-refresh=false"); code != 2 ||
		!strings.Contains(out, "enabled") || !strings.Contains(out, "tool_rules") {
		t.Fatalf("both changes still planned (%d):\n%s", code, out)
	}
}

// R1: created disabled with rules: one attach (disabled), then the rules.
func TestEndToEndToolRulesOnADisabledCreate(t *testing.T) {
	h := newHarness(t)
	site := h.newSite("mcp", "mcp")
	dir := t.TempDir()
	m := h.mark()
	h.apply(dir, mcpAttachConfig(site, fmt.Sprintf("\n  enabled = false\n  tool_rules = [{ tools = [\"x\"], policies = [%q] }]", site+"-access")))
	if got := h.writesWithEnabled(m, site); got != "POST mcp-servers/attach enabled=false,PATCH mcp-servers/tool-rules" {
		t.Fatalf("create disabled: %s", got)
	}
	h.noChanges(dir, "after a disabled create")
}
