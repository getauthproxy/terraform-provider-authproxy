package provider

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
)

// #12 review, also-dos: plan-time tool-rule checks, warnings before rules are removed, a base-path move with restrict
// rules, rule fields this provider doesn't know, JavaScript trimming, server warnings, refusals and drift.

func TestEndToEndToolRulesAreCheckedInThePlan(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	many := []string{}
	for i := 0; i < 17; i++ {
		many = append(many, fmt.Sprintf("%q", fmt.Sprintf("p%02d", i)))
	}
	others := []string{}
	for i := 17; i < 34; i++ {
		others = append(others, fmt.Sprintf("%q", fmt.Sprintf("p%02d", i)))
	}
	for _, c := range []struct{ rules, want string }{
		{`{ except = ["a"], policies = ["p"] }`, "an except needs a tools list"},
		{`{ kinds = ["resource"], tools = ["*"], except = ["a"], policies = ["p"] }`, "except takes tool, prompt or event names"},
		{`{ tools = ["a"], uris = ["file://"], policies = ["p"] }`, "URIs need kinds to include resource"},
		{`{ kinds = ["tool", "resource"], uris = ["file://"], policies = ["p"] }`, "list the tool, prompt or event names"},
		{`{ kinds = ["resource"], policies = ["p"] }`, "list the resource URI prefixes"},
		{`{ kinds = ["resource"], tools = ["a"], policies = ["p"] }`, "list the resource URI prefixes"},
		{fmt.Sprintf(`{ tools = ["a"], policies = [%s] }, { tools = ["b"], policies = [%s] }`, strings.Join(many, ","), strings.Join(others, ",")),
			"at most 32 per attachment"},
	} {
		writeConfig(t, dir, mcpAttachConfig("a-site", "\n  tool_rules = ["+c.rules+"]"))
		if code, out := h.tf(dir, "plan", "-input=false"); code == 0 || !strings.Contains(flat(out), c.want) {
			t.Errorf("%s: want %q (%d):\n%s", c.rules, c.want, code, out)
		}
	}
	twentyOne := strings.TrimSuffix(strings.Repeat(`{ tools = ["a"], policies = ["p"] },`, 21), ",")
	writeConfig(t, dir, mcpAttachConfig("a-site", "\n  tool_rules = ["+twentyOne+"]"))
	if code, out := h.tf(dir, "plan", "-input=false"); code == 0 || !strings.Contains(flat(out), "at most 20 per attachment") {
		t.Errorf("21 rules: want the cap (%d):\n%s", code, out)
	}
	var paths []string
	for i := 0; i < 51; i++ {
		paths = append(paths, fmt.Sprintf(`{ path = "/p%d", action = "public" }`, i))
	}
	writeConfig(t, dir, siteConfig("a-site", "A", "\n  path_rules = ["+strings.Join(paths, ",")+"]"))
	if code, out := h.tf(dir, "plan", "-input=false"); code == 0 || !strings.Contains(flat(out), "AuthProxy takes at most 50") {
		t.Errorf("51 path rules: want the cap (%d):\n%s", code, out)
	}
	// Accepted: resource-only with every resource, prompts by name.
	for _, ok := range []string{`{ kinds = ["resource"], tools = ["*"], policies = ["p"] }`, `{ kinds = ["prompt"], tools = ["x"], policies = ["p"] }`,
		`{ kinds = ["resource"], uris = ["file://"], policies = ["p"] }`} {
		writeConfig(t, dir, mcpAttachConfig("a-site", "\n  tool_rules = ["+ok+"]"))
		if code, out := h.tf(dir, "validate"); code != 0 {
			t.Errorf("%s: want valid (%d):\n%s", ok, code, out)
		}
	}
}

// Unset path_rules / tool_rules clear them: the plan warns when that removes rules AuthProxy holds.
func TestEndToEndRemovingHeldRulesWarns(t *testing.T) {
	h := newHarness(t)
	slug := testSiteSlug(t, "s")
	dir := t.TempDir()
	h.apply(dir, siteConfig(slug, slug, fmt.Sprintf(`
  path_rules = [
    { path = "/health", action = "public" },
    { path = "/admin", action = "restrict", policies = [%q] },
  ]`, slug+"-access")))
	writeConfig(t, dir, siteConfig(slug, slug, `
  path_rules = [{ path = "/health", action = "public" }]`))
	if code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false"); code != 2 || !strings.Contains(flat(out), "Restrict rules will be removed") ||
		!strings.Contains(flat(out), "/admin") {
		t.Fatalf("want the warning (%d):\n%s", code, out)
	}
	h.apply(dir, siteConfig(slug, slug, ""))
	if code, out := h.tf(dir, "plan", "-input=false"); code != 0 || strings.Contains(out, "will be removed") {
		t.Fatalf("no warning once they are gone (%d):\n%s", code, out)
	}

	site := h.newSite("mcp", "mcp")
	dir2 := t.TempDir()
	h.apply(dir2, mcpAttachConfig(site, fmt.Sprintf("\n  tool_rules = [{ tools = [\"*\"], policies = [%q] }]", site+"-access")))
	writeConfig(t, dir2, mcpAttachConfig(site, ""))
	if code, out := h.tf(dir2, "plan", "-detailed-exitcode", "-input=false"); code != 2 || !strings.Contains(flat(out), "Tool rules will be removed") {
		t.Fatalf("want the tool rules warning (%d):\n%s", code, out)
	}
}

// A base-path move with new restrict rules: the held rules plus the new restrict ones before the backend, the final
// list after; a new rule AuthProxy would refuse under the old base path is written after, with a warning.
func TestEndToEndBasePathMoveKeepsRestrictRules(t *testing.T) {
	h := newHarness(t)
	slug := testSiteSlug(t, "s")
	dir := t.TempDir()
	policy := slug + "-access"
	rule := func(p string) string {
		return fmt.Sprintf("\n  path_rules = [{ path = %q, action = \"restrict\", policies = [%q] }]", p, policy)
	}
	h.apply(dir, siteOn(slug, "api", "https://backend.example.com", rule("/v1/admin")))
	m := h.mark()
	h.apply(dir, siteOn(slug, "api", "https://backend.example.com/v1", rule("/admin")))
	if got := strings.Join(h.writesSince(m, slug), ","); got != "PATCH path-rules,PATCH backend,PATCH path-rules" {
		t.Fatalf("writes: %s", got)
	}
	h.rec.mu.Lock()
	var first map[string]any
	for i := m; i < len(h.rec.requests); i++ {
		if strings.Contains(h.rec.requests[i], "/path-rules") {
			first = h.rec.bodies[i]
			break
		}
	}
	h.rec.mu.Unlock()
	if r, _ := first["rules"].([]any); len(r) != 2 {
		t.Fatalf("the held and the new rules first: %v", first)
	}
	if v := h.siteView(slug)["pathRules"].([]any); len(v) != 1 || v[0].(map[string]any)["path"] != "/admin" {
		t.Fatalf("view: %v", v)
	}
	h.noChanges(dir, "after the move")

	// Back to the origin with /v1/admin: refused under /v1 until the backend moves, so written after, with a warning.
	writeConfig(t, dir, siteOn(slug, "api", "https://backend.example.com", rule("/v1/admin")))
	if code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false"); code != 2 || !strings.Contains(flat(out), "New restrict rules apply after the backend moves") {
		t.Fatalf("want the warning (%d):\n%s", code, out)
	}
	m = h.mark()
	h.apply(dir, siteOn(slug, "api", "https://backend.example.com", rule("/v1/admin")))
	if got := strings.Join(h.writesSince(m, slug), ","); got != "PATCH backend,PATCH path-rules" {
		t.Fatalf("writes: %s", got)
	}
	h.noChanges(dir, "back on the origin")
}

// A rule field this provider doesn't know (a newer AuthProxy) fails the refresh instead of being dropped on the next write.
func TestEndToEndUnknownRuleFieldsFailClosed(t *testing.T) {
	h := newHarness(t)
	h.skipInContract("needs a rule field the dashboard doesn't have yet")
	slug := testSiteSlug(t, "s")
	dir := t.TempDir()
	h.apply(dir, siteConfig(slug, slug, `
  path_rules = [{ path = "/health", action = "public" }]`))
	h.api.mu.Lock()
	h.api.siteMap[slug].settings["pathRules"].([]any)[0].(map[string]any)["headers"] = map[string]any{"in": []any{"x"}}
	h.api.mu.Unlock()
	if code, out := h.tf(dir, "plan", "-input=false"); code == 0 || !strings.Contains(flat(out), "rule field path_rules[0].headers") {
		t.Fatalf("want the unknown field (%d):\n%s", code, out)
	}
	h.api.mu.Lock()
	r := h.api.siteMap[slug].settings["pathRules"].([]any)[0].(map[string]any)
	delete(r, "headers")
	r["ip"] = map[string]any{"in": []any{"192.0.2.0/24"}, "asn": []any{"1"}}
	h.api.mu.Unlock()
	if code, out := h.tf(dir, "plan", "-input=false"); code == 0 || !strings.Contains(flat(out), "rule field path_rules[0].ip.asn") {
		t.Fatalf("want the unknown nested field (%d):\n%s", code, out)
	}
	h.api.mu.Lock()
	r["ip"] = nil
	h.api.mu.Unlock()

	site := h.newSite("mcp", "mcp")
	dir2 := t.TempDir()
	h.apply(dir2, mcpAttachConfig(site, fmt.Sprintf("\n  tool_rules = [{ tools = [\"*\"], policies = [%q] }]", site+"-access")))
	h.api.mu.Lock()
	h.api.siteMap[site].servers[0].toolRules.([]any)[0].(map[string]any)["arguments"] = map[string]any{}
	h.api.mu.Unlock()
	if code, out := h.tf(dir2, "plan", "-input=false"); code == 0 || !strings.Contains(flat(out), "rule field tool_rules[0].arguments") {
		t.Fatalf("want the unknown tool-rule field (%d):\n%s", code, out)
	}
	h.api.mu.Lock()
	delete(h.api.siteMap[site].servers[0].toolRules.([]any)[0].(map[string]any), "arguments")
	h.api.mu.Unlock()
}

// AuthProxy trims as JavaScript does (U+FEFF too): the comparison does the same.
func TestRuleComparisonTrimsAsJavaScript(t *testing.T) {
	if canonicalPathRules([]pathRule{{Path: "\ufeff/x", Action: "public", Methods: []string{"\ufeffget"}}}) !=
		canonicalPathRules([]pathRule{{Path: "/x", Action: "public"}}) {
		t.Error("path rules: U+FEFF is not trimmed")
	}
	if canonicalToolRules([]toolRule{{Tools: []string{"\ufeffa"}, Policies: []string{"p"}}}) != canonicalToolRules([]toolRule{{Tools: []string{"a"}, Policies: []string{"p"}}}) {
		t.Error("tool rules: U+FEFF is not trimmed")
	}
}

// AuthProxy's warnings become Terraform warnings; a refused rule update changes nothing.
func TestEndToEndToolRuleWarningsAndRefusals(t *testing.T) {
	h := newHarness(t)
	site := h.newSite("mcp", "mcp")
	dir := t.TempDir()
	staff := site + "-access"
	if h.contract {
		t.Log("contract mode: the server warns about names only for REST APIs with a compiled tool list")
	} else {
		out := h.apply(dir, mcpAttachConfig(site, fmt.Sprintf("\n  tool_rules = [{ tools = [\"typo_search\"], policies = [%q] }]", staff)))
		if !strings.Contains(flat(out), "Tool rules: toolRules") || !strings.Contains(flat(out), "typo_search") {
			t.Fatalf("want the server's warning:\n%s", out)
		}
	}
	h.apply(dir, mcpAttachConfig(site, fmt.Sprintf("\n  tool_rules = [{ tools = [\"search\"], policies = [%q] }]", staff)))
	writeConfig(t, dir, mcpAttachConfig(site, "\n  tool_rules = [{ tools = [\"*\"], policies = [\"tf-no-such-policy\"] }]"))
	m := h.mark()
	if code, out := h.tf(dir, "apply", "-auto-approve", "-input=false"); code == 0 || !strings.Contains(flat(out), "nothing else was changed") {
		t.Fatalf("want the refusal (%d):\n%s", code, out)
	}
	if got := h.writesWithEnabled(m, site); got != "PATCH mcp-servers/tool-rules" {
		t.Fatalf("writes: %s", got)
	}
	if r := h.attachedWiki(site)["toolRules"].([]any); len(r) != 1 || fmt.Sprint(r[0].(map[string]any)["tools"]) != "[search]" {
		t.Fatalf("view: %v", r)
	}
}

// Drift that widens access (a restrict path moved, methods added, a country condition changed) is put back.
func TestEndToEndWideningDriftIsCorrected(t *testing.T) {
	h := newHarness(t)
	slug := testSiteSlug(t, "s")
	dir := t.TempDir()
	policy := slug + "-access"
	cfg := siteConfig(slug, slug, fmt.Sprintf(`
  path_rules = [
    { path = "/admin", action = "restrict", methods = ["POST"], policies = [%q] },
    { path = "/hooks", action = "public", methods = ["POST"], country = { not_in = ["DE"] } },
  ]`, policy))
	h.apply(dir, cfg)
	h.noChanges(dir, "after create")
	for _, drift := range [][]any{
		{map[string]any{"path": "/adm", "action": "restrict", "methods": []any{"POST"}, "policies": []any{policy}},
			map[string]any{"path": "/hooks", "action": "public", "methods": []any{"POST"}, "country": map[string]any{"notIn": []any{"DE"}}}},
		{map[string]any{"path": "/admin", "action": "restrict", "methods": []any{"POST"}, "policies": []any{policy}},
			map[string]any{"path": "/hooks", "action": "public", "methods": []any{"POST", "GET", "PUT"}, "country": map[string]any{"notIn": []any{"DE"}}}},
		{map[string]any{"path": "/admin", "action": "restrict", "methods": []any{"POST"}, "policies": []any{policy}},
			map[string]any{"path": "/hooks", "action": "public", "methods": []any{"POST"}, "country": map[string]any{"in": []any{"DE"}}}},
	} {
		h.mustCall(http.MethodPatch, h.path("sites/"+slug+"/path-rules"), map[string]any{"rules": drift})
		if code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false"); code != 2 || !strings.Contains(out, "path_rules") {
			t.Fatalf("want the drift %v (%d):\n%s", drift, code, out)
		}
		h.apply(dir, cfg)
		h.noChanges(dir, "after putting it back")
	}
	if v := h.siteView(slug)["pathRules"].([]any); fmt.Sprint(v[1].(map[string]any)["country"]) != "map[notIn:[DE]]" {
		t.Fatalf("view: %v", v)
	}
}

// An api site with a base path moving to web (an origin backend) with a new restrict rule: the rule goes before the
// backend, which goes before the type, so the path is never unrestricted on the new backend.
func TestEndToEndToWebWithABasePathMoveKeepsRestrictRules(t *testing.T) {
	h := newHarness(t)
	slug := testSiteSlug(t, "s")
	dir := t.TempDir()
	h.apply(dir, siteOn(slug, "api", "https://backend.example.com/v1", ""))
	m := h.mark()
	h.apply(dir, siteOn(slug, "web", "https://backend.example.com",
		fmt.Sprintf("\n  path_rules = [{ path = \"/admin\", action = \"restrict\", policies = [%q] }]", slug+"-access")))
	if got := strings.Join(h.writesSince(m, slug), ","); got != "PATCH path-rules,PATCH backend,PATCH type" {
		t.Fatalf("writes: %s", got)
	}
	if v := h.siteView(slug); v["siteType"] != "web" || len(v["pathRules"].([]any)) != 1 {
		t.Fatalf("view: %v", v)
	}
	h.noChanges(dir, "on web")
}
