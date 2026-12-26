package provider

import (
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
)

const (
	logoOne = "iVBORw0KGgoAAAANSUhEUgAAACAAAAAgCAIAAAD8GO2jAAAAKklEQVR4nGP4UKFBU8QwasGoBaMWjFowasGoBaMWjFowasGoBaMWDBULAGTHQFuY+MqUAAAAAElFTkSuQmCC"
	logoTwo = "iVBORw0KGgoAAAANSUhEUgAAACAAAAAgCAIAAAD8GO2jAAAAK0lEQVR4nGPQOPGBpohh1IJRC0YtGLVg1IJRC0YtGLVg1IJRC0YtGCoWAACWGYBqRZNTsQAAAABJRU5ErkJggg=="
)

// sql runs a statement on the contract dashboard's own D1 (AUTHPROXY_CONTRACT_SQL, a command as a JSON list; the statement
// goes last), for a state only the outside world makes, such as a certificate that was issued. False when there is none.
func (h *harness) sql(statement string) bool {
	raw := os.Getenv("AUTHPROXY_CONTRACT_SQL")
	if !h.contract || raw == "" {
		return false
	}
	var argv []string
	must(h.t, json.Unmarshal([]byte(raw), &argv))
	cmd := exec.Command(argv[0], append(argv[1:], statement)...)
	cmd.Dir = os.Getenv("AUTHPROXY_CONTRACT_SQL_DIR")
	if out, err := cmd.CombinedOutput(); err != nil {
		h.t.Fatalf("%s: %v\n%s", statement, err, out)
	}
	return true
}

func partSite(siteType, rest string) string {
	return `resource "authproxy_site" "x" {
  name        = "Parts"
  slug        = "tf-parts"
  site_type   = "` + siteType + `"
  backend_url = "https://app.example.com"
}
` + rest
}

// importedAgain: forgets the resource, imports it, and plans nothing (or only what the import can't know).
func (h *harness) importedAgain(dir, address, id string) {
	h.t.Helper()
	if code, out := h.tf(dir, "state", "rm", address); code != 0 {
		h.t.Fatal(out)
	}
	if code, out := h.tf(dir, "import", address, id); code != 0 {
		h.t.Fatalf("import (%d):\n%s", code, out)
	}
}

// alreadySet: a create that finds something made by hand stops and names the import.
func (h *harness) alreadySet(dir, address string) {
	h.t.Helper()
	if code, out := h.tf(dir, "state", "rm", address); code != 0 {
		h.t.Fatal(out)
	}
	if code, out := h.tf(dir, "apply", "-auto-approve", "-input=false"); code == 0 || !strings.Contains(out, "terraform import") {
		h.t.Fatalf("a create over something made by hand (%d):\n%s", code, out)
	}
}

func TestEndToEndSiteBranding(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	cfg := func(body string) string {
		return partSite("web", `resource "authproxy_site_branding" "x" {
  site = authproxy_site.x.slug
`+body+`
}`)
	}
	branding := func() map[string]any {
		return h.mustCall(http.MethodGet, h.path("sites/tf-parts/branding"), nil)["branding"].(map[string]any)
	}
	h.apply(dir, cfg("  name = \"Bakery\"\n  accent = \"#ff8800\"\n  logo = \""+logoOne+"\""))
	h.planIsEmpty(dir)
	first := branding()
	if first["name"] != "Bakery" || first["accent"] != "#ff8800" || first["logo"] == nil {
		t.Fatalf("branding: %v", first)
	}
	// The logo goes out only when it changes: AuthProxy takes one every few seconds.
	h.apply(dir, cfg("  name = \"Bakery two\"\n  accent = \"#ff8800\"\n  logo = \""+logoOne+"\""))
	if _, b := h.lastRequest(http.MethodPatch); b["logo"] != nil || b["name"] != "Bakery two" {
		t.Fatalf("an unchanged logo was sent again: %v", b["logo"])
	}
	h.apply(dir, cfg("  name = \"Bakery two\"\n  logo = \""+logoTwo+"\""))
	h.planIsEmpty(dir)
	if b := branding(); b["accent"] != nil || b["logo"].(map[string]any)["path"] == first["logo"].(map[string]any)["path"] {
		t.Fatalf("accent removed, logo changed: %v", b)
	}
	// A logo removed by hand is in the plan; a change between plan and apply is refused.
	h.mustCall(http.MethodPatch, h.path("sites/tf-parts/branding"), map[string]any{"logo": nil})
	if code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false"); code != 2 || !strings.Contains(out, "+ logo ") {
		t.Fatalf("drift of the logo (%d):\n%s", code, out)
	}
	code, out := h.plannedThenChanged(dir, cfg("  name = \"Bakery three\""), func() {
		h.mustCall(http.MethodPatch, h.path("sites/tf-parts/branding"), map[string]any{"name": "By hand"})
	})
	refusedAsChanged(t, code, out)
	h.apply(dir, cfg("  name = \"Bakery three\""))
	h.importedAgain(dir, "authproxy_site_branding.x", h.org+"/tf-parts")
	h.planIsEmpty(dir)
	h.alreadySet(dir, "authproxy_site_branding.x")
	h.importedAgainAfterRefusal(dir, "authproxy_site_branding.x", h.org+"/tf-parts")
	h.apply(dir, partSite("web", ""))
	if b := branding(); b["name"] != nil || b["accent"] != nil || b["logo"] != nil {
		t.Fatalf("destroy left %v", b)
	}
	for body, want := range map[string]string{
		"":                          "at least one of name, accent and logo",
		"  name = \"a  b\"":         "one line, without spaces around it or several in a row",
		"  accent = \"#FF8800\"":    "in lowercase",
		"  logo = \"not base64 !\"": "a PNG file in base64",
	} {
		writeConfig(t, dir, cfg(body))
		if code, out := h.tf(dir, "plan", "-input=false"); code == 0 || !strings.Contains(oneLine(out), want) {
			t.Fatalf("%q: want %q (%d):\n%s", body, want, code, out)
		}
	}
}

// importedAgainAfterRefusal: an import after alreadySet, whose state no longer has the resource.
func (h *harness) importedAgainAfterRefusal(dir, address, id string) {
	h.t.Helper()
	if code, out := h.tf(dir, "import", address, id); code != 0 {
		h.t.Fatalf("import (%d):\n%s", code, out)
	}
}

func signInPageConfig(path, assets string) string {
	return partSite("web", `resource "authproxy_site_sign_in_page" "x" {
  site   = authproxy_site.x.slug
  path   = "`+path+`"
  assets = [`+assets+`]
}`)
}

func TestEndToEndSiteSignInPage(t *testing.T) {
	h := newHarness(t)
	h.skipInContract("AuthProxy asks the site's real backend for the page")
	dir := t.TempDir()
	h.apply(dir, signInPageConfig("/login", `"/login-assets"`))
	h.planIsEmpty(dir)
	if out := h.apply(dir, signInPageConfig("/enter", "")); !strings.Contains(oneLine(out), "loads 2 file(s) outside `assets`") {
		t.Fatalf("no warning about the files:\n%s", out)
	}
	h.planIsEmpty(dir)
	h.importedAgain(dir, "authproxy_site_sign_in_page.x", h.org+"/tf-parts")
	h.planIsEmpty(dir)
	code, out := h.plannedThenChanged(dir, signInPageConfig("/login", ""), func() {
		h.mustCall(http.MethodPatch, h.path("sites/tf-parts/sign-in-page"), map[string]any{"path": "/by-hand"})
	})
	refusedAsChanged(t, code, out)
	h.alreadySet(dir, "authproxy_site_sign_in_page.x")
	h.importedAgainAfterRefusal(dir, "authproxy_site_sign_in_page.x", h.org+"/tf-parts")
	h.apply(dir, partSite("web", ""))
	if p := h.mustCall(http.MethodGet, h.path("sites/tf-parts/sign-in-page"), nil)["signInPage"]; p != nil {
		t.Fatalf("destroy left %v", p)
	}
}

// The page isn't there: AuthProxy says so, nothing is set and nothing is in the state. (In contract mode the backend is one
// that can't answer, so this is also the real server's refusal.)
func TestEndToEndSiteSignInPageThatDoesNotAnswer(t *testing.T) {
	h := newHarness(t)
	if h.api != nil {
		h.api.signInPageDown = true
	}
	dir := t.TempDir()
	writeConfig(t, dir, signInPageConfig("/login", `"/login-assets"`))
	if code, out := h.tf(dir, "apply", "-auto-approve", "-input=false"); code == 0 || !strings.Contains(out, "sign_in_page_check_failed") {
		t.Fatalf("(%d):\n%s", code, out)
	}
	if st := readState(t, dir); strings.Contains(st, "authproxy_site_sign_in_page") {
		t.Fatalf("a page that was refused is in the state:\n%s", st)
	}
	for path, want := range map[string]string{"/login/": "without a / at its end", "login": "a path such as /login"} {
		writeConfig(t, dir, signInPageConfig(path, ""))
		if code, out := h.tf(dir, "plan", "-input=false"); code == 0 || !strings.Contains(oneLine(out), want) {
			t.Fatalf("%q (%d):\n%s", path, code, out)
		}
	}
}

func TestEndToEndSiteEventWebhooks(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	cfg := func(hosts string) string {
		return partSite("mcp", `resource "authproxy_site_event_webhooks" "x" {
  site  = authproxy_site.x.slug
  hosts = [`+hosts+`]
}`)
	}
	h.apply(dir, cfg(`"hooks.example.com"`))
	h.apply(dir, cfg(`"hooks.example.com", "events.example.org"`))
	h.planIsEmpty(dir)
	h.importedAgain(dir, "authproxy_site_event_webhooks.x", h.org+"/tf-parts")
	h.planIsEmpty(dir)
	code, out := h.plannedThenChanged(dir, cfg(`"events.example.org"`), func() {
		h.mustCall(http.MethodPatch, h.path("sites/tf-parts/event-webhooks"), map[string]any{"hosts": []any{}})
	})
	refusedAsChanged(t, code, out)
	h.apply(dir, cfg(`"events.example.org"`))
	h.alreadySet(dir, "authproxy_site_event_webhooks.x")
	h.importedAgainAfterRefusal(dir, "authproxy_site_event_webhooks.x", h.org+"/tf-parts")
	h.apply(dir, partSite("mcp", ""))
	if hosts := h.mustCall(http.MethodGet, h.path("sites/tf-parts/event-webhooks"), nil)["hosts"].([]any); len(hosts) != 0 {
		t.Fatalf("destroy left %v", hosts)
	}
}

func guardrailConfig(list string) string {
	return gateway("") + `
resource "authproxy_site_mcp_guardrails" "x" {
  site       = authproxy_site.x.slug
  mcp_server = authproxy_site_mcp_server.x.mcp_server
  guardrails = [` + list + `]
}`
}

func TestEndToEndSiteMCPGuardrails(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	held := func() []any {
		return h.mustCall(http.MethodGet, h.path("sites/tf-gateway/mcp-servers/guardrails?mcpServer=wiki"), nil)["guardrails"].([]any)
	}
	const (
		refunds = `{ name = "Refunds up to 100", tools = ["create_refund"], except = ["create_refund_test"], otherwise = "ask", limits = [
      { argument = "amount", min = 0, max = 100.5, as_text = true },
      { argument = "currency", one_of = ["EUR", "CHF"], ignore_case = true },
      { argument = "kind", one_of_numbers = [1, 2], optional = true },
      { argument = "test", equals = false },
      { argument = "to[].email", email_domains = ["acme.com"] },
      { argument = "link", web_hosts = ["acme.com"] },
    ] }`
		cards = `{ name = "No cards out", tools = ["*"], hide = ["card", "password"], also = ["resource"], leave = ["order_id"], mode = "enforce" }`
		token = `{ name = "No tokens in", tools = ["*"], refuse = ["token"] }`
	)
	h.apply(dir, guardrailConfig(refunds+","+cards+","+token))
	h.planIsEmpty(dir)
	first := held()
	if len(first) != 3 || first[0].(map[string]any)["mode"] != "trial" || first[1].(map[string]any)["mode"] != "enforce" {
		t.Fatalf("guardrails: %v", first)
	}
	h.importedAgain(dir, "authproxy_site_mcp_guardrails.x", h.org+"/tf-gateway/wiki")
	h.planIsEmpty(dir)

	// Reordered, one dropped, one enforced: each keeps its id (and what AuthProxy counted under it).
	h.apply(dir, guardrailConfig(cards+","+strings.Replace(token, "refuse = [", `mode = "enforce", refuse = ["card", `, 1)))
	h.planIsEmpty(dir)
	now := held()
	if len(now) != 2 || now[0].(map[string]any)["id"] != first[1].(map[string]any)["id"] || now[1].(map[string]any)["id"] != first[2].(map[string]any)["id"] {
		t.Fatalf("ids: %v, then %v", first, now)
	}

	// Weakening an enforced one warns, and goes through.
	writeConfig(t, dir, guardrailConfig(cards))
	if code, out := h.tf(dir, "plan", "-input=false"); code != 0 || !strings.Contains(oneLine(out), "after the apply): No tokens in.") {
		t.Fatalf("no warning (%d):\n%s", code, out)
	}
	h.apply(dir, guardrailConfig(cards))

	// Changed by hand after the plan: refused.
	code, out := h.plannedThenChanged(dir, guardrailConfig(cards+","+token), func() {
		g := held()[0].(map[string]any)
		delete(g, "last7Days")
		g["mode"] = "trial"
		h.mustCall(http.MethodPatch, h.path("sites/tf-gateway/mcp-servers/guardrails"), map[string]any{"mcpServer": "wiki", "guardrails": []any{g}, "confirm": "tf-gateway"})
	})
	refusedAsChanged(t, code, out)
	h.apply(dir, guardrailConfig(cards+","+token))
	// A tool rule written in the same apply shares the stored list: neither gets in the other's way.
	both := strings.Replace(guardrailConfig(token), "mcp_server = authproxy_mcp_server.wiki.slug", "mcp_server = authproxy_mcp_server.wiki.slug\n  tool_rules = [{ tools = [\"*\"], policies = [authproxy_access_policy.ops.slug] }]", 1)
	h.apply(dir, both)
	h.planIsEmpty(dir)
	h.apply(dir, gateway(""))
	h.planIsEmpty(dir)
	if left := held(); len(left) != 0 {
		t.Fatalf("destroy left %v", left)
	}
}

func TestEndToEndGuardrailChecks(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	for g, want := range map[string]string{
		"":                              "1 to 30",
		`{ name = "a", tools = ["x"] }`: "does one thing",
		`{ name = "a", tools = ["x"], refuse = ["card"], hide = ["card"] }`:                                  "does one thing",
		`{ name = "a", tools = ["x"], limits = [{ argument = "n" }] }`:                                       "says one thing",
		`{ name = "a", tools = ["x"], limits = [{ argument = "n", max = 1, equals = true }] }`:               "says one thing",
		`{ name = "a", tools = ["x"], refuse = ["password"] }`:                                               "must be one of card, iban, token",
		`{ name = "a", tools = ["x"], refuse = ["card"] }, { name = "a", tools = ["y"], refuse = ["card"] }`: "is used twice",
	} {
		writeConfig(t, dir, guardrailConfig(g))
		if code, out := h.tf(dir, "plan", "-input=false"); code == 0 || !strings.Contains(oneLine(out), want) {
			t.Fatalf("%q: want %q (%d):\n%s", g, want, code, out)
		}
	}
	// AuthProxy refuses an enforced limit on a tool nobody has seen: with what to do, and nothing in the state.
	writeConfig(t, dir, guardrailConfig(`{ name = "a", tools = ["unknown_tool"], mode = "enforce", limits = [{ argument = "n", min = 0, max = 1 }] }`))
	if code, out := h.tf(dir, "apply", "-auto-approve", "-input=false"); code == 0 || !strings.Contains(oneLine(out), `apply it with mode = "trial"`) {
		t.Fatalf("(%d):\n%s", code, out)
	}
	if strings.Contains(readState(t, dir), "authproxy_site_mcp_guardrails") {
		t.Fatal("a refused guardrail is in the state")
	}
}

func domainConfig(activation string) string {
	return partSite("web", `resource "authproxy_site_custom_domain" "x" {
  site     = authproxy_site.x.slug
  hostname = "admin.tf-parts.example.com"
}
output "txt" { value = "${authproxy_site_custom_domain.x.ownership_record.name} ${authproxy_site_custom_domain.x.ownership_record.value}" }
output "cname" { value = authproxy_site_custom_domain.x.traffic_record.value }
`+activation)
}

func activation(primary string) string {
	return `resource "authproxy_site_custom_domain_activation" "x" {
  site            = authproxy_site_custom_domain.x.site
  hostname        = authproxy_site_custom_domain.x.hostname
  timeout_minutes = 1
` + primary + `
}`
}

func TestEndToEndSiteCustomDomain(t *testing.T) {
	h := newHarness(t)
	h.env = append(h.env, "AUTHPROXY_TF_TEST_POLL_MS=50")
	dir := t.TempDir()
	h.apply(dir, domainConfig(""))
	h.planIsEmpty(dir)
	if _, out := h.tf(dir, "output"); !strings.Contains(out, "admin.tf-parts.example.com ") || !strings.Contains(out, "cname") {
		t.Fatalf("the DNS records:\n%s", out)
	}
	h.importedAgain(dir, "authproxy_site_custom_domain.x", h.org+"/tf-parts")
	h.planIsEmpty(dir)
	h.alreadySet(dir, "authproxy_site_custom_domain.x")
	h.importedAgainAfterRefusal(dir, "authproxy_site_custom_domain.x", h.org+"/tf-parts")

	if h.contract {
		// The world outside: both records and the certificate are there.
		if !h.sql("UPDATE custom_domains SET status = 'active', cert_state = 'ok', dns_bad_reads = 0 WHERE hostname = 'admin.tf-parts.example.com'") {
			t.Skip("contract mode without AUTHPROXY_CONTRACT_SQL: a domain can't become active")
		}
	} else {
		h.api.siteMap["tf-parts"].parts.domainAfter = 3
	}
	domain := func() map[string]any {
		d, _ := h.mustCall(http.MethodGet, h.path("sites/tf-parts/custom-domain"), nil)["customDomain"].(map[string]any)
		return d
	}
	h.apply(dir, domainConfig(activation("")))
	h.planIsEmpty(dir)
	if d := domain(); d["status"] != "active" || d["primary"] != false {
		t.Fatalf("domain: %v", d)
	}
	if out := h.apply(dir, domainConfig(activation("  primary = true"))); !strings.Contains(out, "Everyone signs in again") {
		t.Fatalf("no warning about the main address:\n%s", out)
	}
	h.planIsEmpty(dir)
	h.importedAgain(dir, "authproxy_site_custom_domain_activation.x", h.org+"/tf-parts")
	h.planIsEmpty2(dir, "timeout_minutes")
	h.apply(dir, domainConfig(activation("  primary = true")))
	// Back by hand after the plan: not undone unseen.
	code, out := h.plannedThenChanged(dir, domainConfig(strings.Replace(activation("  primary = true"), "= 1", "= 2", 1)), func() {
		h.mustCall(http.MethodPost, h.path("sites/tf-parts/custom-domain/primary"), map[string]any{"primary": false})
	})
	refusedAsChanged(t, code, out)
	h.apply(dir, domainConfig(activation("  primary = true")))
	// Only the activation destroyed: the domain stays, the permanent address is the main one.
	h.apply(dir, domainConfig(""))
	if d := domain(); d == nil || d["primary"] != false {
		t.Fatalf("after the activation's destroy: %v", d)
	}
	h.apply(dir, partSite("web", ""))
	if d := domain(); d != nil {
		t.Fatalf("destroy left %v", d)
	}
}

// planIsEmpty2: a plan that changes nothing but the named attribute, which an import can't know.
func (h *harness) planIsEmpty2(dir, attribute string) {
	h.t.Helper()
	code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false")
	if code != 2 || !strings.Contains(out, "~ "+attribute) || strings.Count(out, "\n      ~ ") != 1 {
		h.t.Fatalf("want a plan that changes only %s (%d):\n%s", attribute, code, out)
	}
}

// The DNS records never come: the apply says what AuthProxy sees, keeps the domain, and the next one goes on waiting.
func TestEndToEndCustomDomainThatNeverActivates(t *testing.T) {
	h := newHarness(t)

	if h.api != nil {
		h.api.domainChecks = -1
	}
	dir := t.TempDir()
	writeConfig(t, dir, domainConfig(activation("")))
	h.env = append(h.env, "AUTHPROXY_TF_TEST_POLL_MS=61000") // one check, and the next would be after the minute
	code, out := h.tf(dir, "apply", "-auto-approve", "-input=false")
	if flat := oneLine(out); code == 0 || !strings.Contains(flat, "isn't active after 1m0s") || !strings.Contains(flat, "Apply again to go on waiting") {
		t.Fatalf("(%d):\n%s", code, out)
	}
	st := readState(t, dir)
	if !strings.Contains(st, `"authproxy_site_custom_domain"`) || strings.Contains(st, `"authproxy_site_custom_domain_activation"`) {
		t.Fatalf("the state after a wait in vain:\n%s", st)
	}
}
