package provider

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// authproxy_site_backend_auth and authproxy_site_code_mode (ADR-067 §16): one per site, create adopts, destroy puts the
// default back (`none`, `off`).

func backendAuthConfig(site, body string) string {
	return siteConfig(site, site, "") + fmt.Sprintf(`
resource "authproxy_site_backend_auth" "b" {
  site = authproxy_site.s.slug%s
}
`, body)
}

func (h *harness) state(dir string) string {
	h.t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "terraform.tfstate"))
	must(h.t, err)
	return string(raw)
}

func TestEndToEndSiteBackendAuthSharedSecret(t *testing.T) {
	h := newHarness(t)
	site := testSiteSlug(t, "s")
	dir := t.TempDir()

	// A new site sends the organization's secret: the resource adopts it (no rotation, nothing revealed).
	m := h.mark()
	h.apply(dir, backendAuthConfig(site, `
  method = "shared_secret"`))
	if got := strings.Join(h.writesSince(m, site), ","); got != "PATCH backend-auth" {
		t.Fatalf("writes: %s", got)
	}
	_, b := h.lastRequest("PATCH")
	if b["method"] != "shared_secret" || b["rotate"] != nil {
		t.Fatalf("adopt: %v", b)
	}
	h.noChanges(dir, "after create")

	// A header name, and a rotation: the minted secret is never in state.
	cfg := func(extra string) string {
		return backendAuthConfig(site, `
  method      = "shared_secret"
  header_name = "X-Origin-Key"`+extra)
	}
	h.apply(dir, cfg(""))
	if _, b := h.lastRequest("PATCH"); b["config"].(map[string]any)["headerName"] != "X-Origin-Key" || b["rotate"] != nil {
		t.Fatalf("header: %v", b)
	}
	if c, _ := h.siteView(site)["backendAuthConfig"].(map[string]any); c["headerName"] != "X-Origin-Key" {
		t.Fatalf("view: %v", h.siteView(site))
	}
	h.noChanges(dir, "after the header")
	h.apply(dir, cfg("\n  rotate_version = 1"))
	if _, b := h.lastRequest("PATCH"); b["rotate"] != true {
		t.Fatalf("rotate: %v", b)
	}
	if st := h.state(dir); strings.Contains(st, fakeRevealedSecret) || strings.Contains(st, "revealed") {
		t.Fatalf("the minted secret is in state:\n%s", st)
	}
	h.noChanges(dir, "after a rotation")
	h.apply(dir, cfg("\n  rotate_version = 2"))
	if _, b := h.lastRequest("PATCH"); b["rotate"] != true {
		t.Fatalf("second rotation: %v", b)
	}
	if h.api != nil && h.api.rotations != 2 {
		t.Fatalf("rotations: %d", h.api.rotations)
	}

	// Changed in the dashboard: the plan puts it back (no rotation).
	h.mustCall(http.MethodPatch, h.path("sites/"+site+"/backend-auth"), map[string]any{"method": "shared_secret", "config": map[string]any{"headerName": "X-Other"}})
	if code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false"); code != 2 || !strings.Contains(out, "X-Other") {
		t.Fatalf("want the drift (%d):\n%s", code, out)
	}
	h.apply(dir, cfg("\n  rotate_version = 2"))
	if _, b := h.lastRequest("PATCH"); b["rotate"] != nil {
		t.Fatalf("putting it back rotates nothing: %v", b)
	}

	// Without the header name: AuthProxy's default (no config).
	h.apply(dir, backendAuthConfig(site, `
  method         = "shared_secret"
  rotate_version = 2`))
	if v := h.siteView(site); v["backendAuthConfig"] != nil || v["backendAuthMethod"] != "shared_secret" {
		t.Fatalf("view: %v", v)
	}
	h.noChanges(dir, "without the header")

	// Destroyed (the site stays): method none, and the site's read-only method follows.
	m = h.mark()
	h.apply(dir, siteConfig(site, site, ""))
	if got := strings.Join(h.writesSince(m, site), ","); got != "PATCH backend-auth" {
		t.Fatalf("writes: %s", got)
	}
	if _, b := h.lastRequest("PATCH"); fmt.Sprint(b) != "map[method:none]" {
		t.Fatalf("destroy: %v", b)
	}
	if v := h.siteView(site); v["backendAuthMethod"] != "none" {
		t.Fatalf("view: %v", v)
	}
	h.noChanges(dir, "after the destroy")
	if code, out := h.tf(dir, "apply", "-refresh-only", "-auto-approve", "-input=false"); code != 0 {
		t.Fatalf("refresh (%d):\n%s", code, out)
	}
	if st := h.state(dir); !strings.Contains(st, `"backend_auth_method": "none"`) {
		t.Fatalf("the site shows the method:\n%s", st)
	}
}

func exchangeIdPConfig() string {
	return `
resource "authproxy_identity_provider" "okta" {
  slug             = "okta"
  name             = "Okta"
  issuer           = "https://acme.okta.com"
  client_id        = "0oa123"
  client_secret_wo = "s3cret"
  token_exchange = {
    retain_user_tokens = true
  }
}
`
}

func exchangeBackendConfig(site, idpRef, extra string) string {
	return exchangeIdPConfig() + siteConfig(site, site, "") + fmt.Sprintf(`
resource "authproxy_site_backend_auth" "b" {
  site   = authproxy_site.s.slug
  method = "token_exchange"
  token_exchange = {
    identity_provider = %s
    subject           = "idp_token"
    profile           = "rfc8693"
    audience          = "api://backend"
  }
}
%s`, idpRef, extra)
}

const oktaAttachment = `
resource "authproxy_site_identity_provider" "okta" {
  site              = authproxy_site.s.slug
  identity_provider = authproxy_identity_provider.okta.slug
}
`

// Token exchange of the users' IdP tokens needs the identity provider on the site's sign-in: without the attachment,
// AuthProxy's refusal says what to add; with it (and the dependency), create and destroy run in the right order.
func TestEndToEndSiteBackendAuthTokenExchange(t *testing.T) {
	h := newHarness(t)
	site := testSiteSlug(t, "s")
	dir := t.TempDir()

	writeConfig(t, dir, exchangeBackendConfig(site, "authproxy_identity_provider.okta.slug", ""))
	code, out := h.tf(dir, "apply", "-auto-approve", "-input=false")
	if code == 0 || !strings.Contains(flat(out), "token_exchange_unavailable") || !strings.Contains(flat(out), "authproxy_site_identity_provider") {
		t.Fatalf("want the refusal with the Terraform hint (%d):\n%s", code, out)
	}

	h.apply(dir, exchangeBackendConfig(site, "authproxy_site_identity_provider.okta.identity_provider", oktaAttachment))
	_, b := h.lastRequest("PATCH")
	c, _ := b["config"].(map[string]any)
	if b["method"] != "token_exchange" || c["identityProvider"] != "okta" || c["subject"] != "idp_token" || c["audience"] != "api://backend" ||
		len(c) != 4 {
		t.Fatalf("write: %v", b)
	}
	v := h.siteView(site)
	if vc, _ := v["backendAuthConfig"].(map[string]any); v["backendAuthMethod"] != "token_exchange" || vc["identityProvider"] != "okta" {
		t.Fatalf("view: %v", v)
	}
	h.noChanges(dir, "after create")

	// Back to shared_secret in place.
	m := h.mark()
	h.apply(dir, exchangeIdPConfig()+siteConfig(site, site, "")+oktaAttachment+`
resource "authproxy_site_backend_auth" "b" {
  site   = authproxy_site.s.slug
  method = "shared_secret"
}
`)
	if got := strings.Join(h.writesSince(m, site), ","); got != "PATCH backend-auth" {
		t.Fatalf("writes: %s", got)
	}
	h.noChanges(dir, "on shared_secret")

	// Everything destroyed: the backend stops exchanging before the identity provider is detached (AuthProxy refuses
	// the detach while the backend uses it).
	h.apply(dir, exchangeBackendConfig(site, "authproxy_site_identity_provider.okta.identity_provider", oktaAttachment))
	if code, out := h.tf(dir, "destroy", "-auto-approve", "-input=false"); code != 0 {
		t.Fatalf("destroy (%d):\n%s", code, out)
	}
}

func TestEndToEndSiteBackendAuthPlanChecks(t *testing.T) {
	h := newHarness(t)
	site := testSiteSlug(t, "s")
	for _, c := range []struct{ body, want string }{
		{"\n  method = \"none\"\n  header_name = \"X-Key\"", `header_name is for method "shared_secret"`},
		{"\n  method = \"token_exchange\"", "the token_exchange block goes with method"},
		{"\n  method = \"shared_secret\"\n  token_exchange = { identity_provider = \"okta\", subject = \"idp_token\", profile = \"rfc8693\", audience = \"a\" }",
			"the token_exchange block goes with method"},
		{"\n  method = \"token_exchange\"\n  token_exchange = { identity_provider = \"okta\", subject = \"idp_token\", profile = \"entra_obo\" }",
			"Entra on-behalf-of needs a scope"},
		{"\n  method = \"basic\"", "must be one of none, shared_secret, token_exchange"},
		{"\n  method = \"shared_secret\"\n  header_name = \"X Key\"", "an HTTP header name"},
	} {
		dir := t.TempDir()
		writeConfig(t, dir, backendAuthConfig(site, c.body))
		if code, out := h.tf(dir, "plan", "-input=false"); code == 0 || !strings.Contains(flat(out), c.want) {
			t.Errorf("%q: want %q (%d):\n%s", c.body, c.want, code, out)
		}
	}
}

func TestEndToEndSiteBackendAuthImport(t *testing.T) {
	h := newHarness(t)
	site := testSiteSlug(t, "s")
	dir := t.TempDir()
	h.apply(dir, siteConfig(site, site, ""))
	h.mustCall(http.MethodPatch, h.path("sites/"+site+"/backend-auth"), map[string]any{"method": "shared_secret", "config": map[string]any{"headerName": "X-Key"}})
	writeConfig(t, dir, backendAuthConfig(site, `
  method      = "shared_secret"
  header_name = "X-Key"`))
	if code, out := h.tf(dir, "import", "-input=false", "authproxy_site_backend_auth.b", h.org+"/"+site); code != 0 {
		t.Fatalf("import (%d):\n%s", code, out)
	}
	h.noChanges(dir, "after the import")
	for _, id := range []string{site, h.org + "/" + site + "/x", h.org + "/Bad_Site"} {
		other := t.TempDir()
		writeConfig(t, other, backendAuthConfig(site, "\n  method = \"none\""))
		if code, out := h.tf(other, "import", "-input=false", "authproxy_site_backend_auth.b", id); code == 0 || !strings.Contains(out, "Invalid import id") {
			t.Errorf("import %q: want Invalid import id (%d):\n%s", id, code, out)
		}
	}

	// The site deleted outside Terraform: the setting goes with it, and the plan makes both again; a destroy that didn't
	// see it go succeeds.
	h.mustCall(http.MethodDelete, h.path("sites/"+site+"?confirm="+site), nil)
	if code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false"); code != 2 || !strings.Contains(out, "2 to add") {
		t.Fatalf("want both re-created (%d):\n%s", code, out)
	}
	if code, out := h.tf(dir, "destroy", "-auto-approve", "-input=false", "-refresh=false"); code != 0 {
		t.Fatalf("destroy of a site already gone (%d):\n%s", code, out)
	}
}

// #13 review R2: creating the resource adopts the site (a production one, perhaps): it never rotates, it records
// rotate_version as the baseline; a later change of rotate_version rotates.
func TestEndToEndSiteBackendAuthCreateNeverRotates(t *testing.T) {
	h := newHarness(t)
	site := testSiteSlug(t, "s")
	dir := t.TempDir()
	cfg := func(v int) string {
		return backendAuthConfig(site, fmt.Sprintf("\n  method         = \"shared_secret\"\n  rotate_version = %d", v))
	}
	h.apply(dir, cfg(7))
	if _, b := h.lastRequest("PATCH"); b["rotate"] != nil {
		t.Fatalf("create rotated: %v", b)
	}
	if h.api != nil && h.api.rotations != 0 {
		t.Fatalf("rotations: %d", h.api.rotations)
	}
	if st := h.state(dir); !strings.Contains(st, `"rotate_version": 7`) {
		t.Fatalf("state:\n%s", st)
	}
	h.noChanges(dir, "after create")
	// A bump: the plan warns, the apply rotates.
	writeConfig(t, dir, cfg(8))
	if code, out := h.tf(dir, "plan", "-input=false"); code != 0 || !strings.Contains(flat(out), "This apply mints a new origin secret for site") {
		t.Fatalf("want the mint warning (%d):\n%s", code, out)
	}
	h.apply(dir, cfg(8))
	if _, b := h.lastRequest("PATCH"); b["rotate"] != true {
		t.Fatalf("bump: %v", b)
	}

	// shared_secret → none (rotate_version bumped there: nothing) → shared_secret with that value: no rotation.
	writeConfig(t, dir, backendAuthConfig(site, "\n  method         = \"none\"\n  rotate_version = 9"))
	if _, out := h.tf(dir, "plan", "-input=false"); strings.Contains(flat(out), "mints a new origin secret") {
		t.Fatalf("no mint warning on none:\n%s", out)
	}
	h.apply(dir, backendAuthConfig(site, "\n  method         = \"none\"\n  rotate_version = 9"))
	writeConfig(t, dir, cfg(9))
	if _, out := h.tf(dir, "plan", "-input=false"); strings.Contains(flat(out), "mints a new origin secret") {
		t.Fatalf("no mint warning back on shared_secret:\n%s", out)
	}
	h.apply(dir, cfg(9))
	if _, b := h.lastRequest("PATCH"); b["rotate"] != nil || b["method"] != "shared_secret" {
		t.Fatalf("back on shared_secret: %v", b)
	}
	if h.api != nil && h.api.rotations != 1 {
		t.Fatalf("rotations: %d", h.api.rotations)
	}

	// -replace: method none, then adopted again (no rotation).
	m := h.mark()
	if code, out := h.tf(dir, "apply", "-auto-approve", "-input=false", "-replace=authproxy_site_backend_auth.b"); code != 0 {
		t.Fatalf("replace (%d):\n%s", code, out)
	}
	h.rec.mu.Lock()
	var sent []string
	for i := m; i < len(h.rec.requests); i++ {
		if strings.Contains(h.rec.requests[i], "/backend-auth") {
			sent = append(sent, fmt.Sprintf("%v/%v", h.rec.bodies[i]["method"], h.rec.bodies[i]["rotate"]))
		}
	}
	h.rec.mu.Unlock()
	if strings.Join(sent, ",") != "none/<nil>,shared_secret/<nil>" {
		t.Fatalf("replace sent: %v", sent)
	}
}

// #13 review R1: an import has no baseline, so the first apply records the configured rotate_version without rotating.
func TestEndToEndSiteBackendAuthImportNeverRotates(t *testing.T) {
	h := newHarness(t)
	site := testSiteSlug(t, "s")
	dir := t.TempDir()
	h.apply(dir, siteConfig(site, site, ""))
	writeConfig(t, dir, backendAuthConfig(site, "\n  method         = \"shared_secret\"\n  rotate_version = 3"))
	if code, out := h.tf(dir, "import", "-input=false", "authproxy_site_backend_auth.b", h.org+"/"+site); code != 0 {
		t.Fatalf("import (%d):\n%s", code, out)
	}
	if _, out := h.tf(dir, "plan", "-input=false"); strings.Contains(flat(out), "mints a new origin secret") {
		t.Fatalf("no mint warning after an import:\n%s", out)
	}
	m := h.mark()
	h.apply(dir, backendAuthConfig(site, "\n  method         = \"shared_secret\"\n  rotate_version = 3"))
	if got := strings.Join(h.writesSince(m, site), ","); got != "PATCH backend-auth" {
		t.Fatalf("writes: %s", got)
	}
	if _, b := h.lastRequest("PATCH"); b["rotate"] != nil {
		t.Fatalf("the first apply after the import rotated: %v", b)
	}
	h.noChanges(dir, "after the first apply")
	h.apply(dir, backendAuthConfig(site, "\n  method         = \"shared_secret\"\n  rotate_version = 4"))
	if _, b := h.lastRequest("PATCH"); b["rotate"] != true {
		t.Fatalf("a later bump rotates: %v", b)
	}
	// The import's mark is gone once a baseline was recorded: removing rotate_version, then setting it, rotates (as for a
	// resource created without one).
	h.apply(dir, backendAuthConfig(site, "\n  method = \"shared_secret\""))
	h.apply(dir, backendAuthConfig(site, "\n  method         = \"shared_secret\"\n  rotate_version = 5"))
	if _, b := h.lastRequest("PATCH"); b["rotate"] != true {
		t.Fatalf("set again after a removal: %v", b)
	}
}

// #13 review 3: a destroy (or a move to another site) leaves the old site with no origin credential: the plan says so.
func TestEndToEndSiteBackendAuthRemovalWarns(t *testing.T) {
	h := newHarness(t)
	site := testSiteSlug(t, "s")
	other := testSiteSlug(t, "t")
	dir := t.TempDir()
	two := siteConfig(site, site, "") + strings.Replace(siteConfig(other, other, ""), `"s"`, `"t"`, 1)
	h.apply(dir, two+`
resource "authproxy_site_backend_auth" "b" {
  site   = authproxy_site.s.slug
  method = "shared_secret"
}
`)
	writeConfig(t, dir, two+`
resource "authproxy_site_backend_auth" "b" {
  site   = authproxy_site.t.slug
  method = "shared_secret"
}
`)
	if code, out := h.tf(dir, "plan", "-input=false"); code != 0 || !strings.Contains(flat(out), "stops receiving its origin credential") ||
		!strings.Contains(flat(out), site) {
		t.Fatalf("want the warning for the old site (%d):\n%s", code, out)
	}
	writeConfig(t, dir, two)
	if code, out := h.tf(dir, "plan", "-input=false"); code != 0 || !strings.Contains(flat(out), "stops receiving its origin credential") {
		t.Fatalf("want the destroy warning (%d):\n%s", code, out)
	}
	h.apply(dir, two+`
resource "authproxy_site_backend_auth" "b" {
  site   = authproxy_site.s.slug
  method = "none"
}
`)
	writeConfig(t, dir, two)
	if _, out := h.tf(dir, "plan", "-input=false"); strings.Contains(flat(out), "stops receiving") {
		t.Fatalf("no warning when the method is already none:\n%s", out)
	}
}

// #13 review 4: public paths and token exchange exclude each other; both refusals say what to change first.
func TestEndToEndPublicPathsAndTokenExchangeHints(t *testing.T) {
	h := newHarness(t)
	site := testSiteSlug(t, "s")
	dir := t.TempDir()
	public := "\n  path_rules = [{ path = \"/health\", action = \"public\" }]"
	cfg := func(siteExtra string) string {
		return exchangeIdPConfig() + siteConfig(site, site, siteExtra) + oktaAttachment + `
resource "authproxy_site_backend_auth" "b" {
  site   = authproxy_site.s.slug
  method = "token_exchange"
  token_exchange = {
    identity_provider = authproxy_site_identity_provider.okta.identity_provider
    subject           = "idp_token"
    profile           = "rfc8693"
    audience          = "api://backend"
  }
}
`
	}
	writeConfig(t, dir, cfg(public))
	if code, out := h.tf(dir, "apply", "-auto-approve", "-input=false"); code == 0 || !strings.Contains(flat(out), "public_path_token_exchange") ||
		!strings.Contains(flat(out), "remove the public path_rules on authproxy_site") {
		t.Fatalf("want the backend-auth hint (%d):\n%s", code, out)
	}
	h.apply(dir, cfg(""))
	writeConfig(t, dir, cfg(public))
	if code, out := h.tf(dir, "apply", "-auto-approve", "-input=false"); code == 0 || !strings.Contains(flat(out), "public_path_token_exchange") ||
		!strings.Contains(flat(out), "off token_exchange in an earlier apply") {
		t.Fatalf("want the path-rules hint (%d):\n%s", code, out)
	}
	h.apply(dir, cfg(""))
}

func codeModeConfig(site, siteType, mode, extra string) string {
	return siteOn(site, siteType, "https://mcp.example.com/mcp", "") + extra + fmt.Sprintf(`
resource "authproxy_site_code_mode" "c" {
  site      = authproxy_site.s.slug
  code_mode = %q%s
}
`, mode, map[bool]string{true: "\n  depends_on = [authproxy_site_mcp_server.wiki]", false: ""}[extra != ""])
}

const wikiAttachment = `
resource "authproxy_mcp_server" "wiki" {
  slug = "tf-cm-wiki"
  name = "Wiki"
  url  = "https://mcp.example.com/mcp"
}

resource "authproxy_site_mcp_server" "wiki" {
  site       = authproxy_site.s.slug
  mcp_server = authproxy_mcp_server.wiki.slug
}
`

// codeModeEligible: whether Code Mode can go on in the organization (a real sign-in, or raised limits). Fake: set it.
func (h *harness) codeModeEligible(set bool) bool {
	h.t.Helper()
	if !h.contract {
		h.api.mu.Lock()
		h.api.codeModeEligible = set
		h.api.mu.Unlock()
		return set
	}
	usage, _ := h.mustCall(http.MethodGet, h.path("code-mode/usage"), nil)["codeMode"].(map[string]any)
	eligible, ok := usage["eligible"].(bool)
	if !ok {
		h.t.Fatalf("code-mode/usage has no codeMode.eligible: %v", usage)
	}
	return eligible
}

// Code Mode on a federated site of an organization where it can go on.
func TestEndToEndSiteCodeMode(t *testing.T) {
	h := newHarness(t)
	if !h.codeModeEligible(true) {
		t.Skip("Code Mode can't go on in this organization (no sign-in yet)")
	}
	site := testSiteSlug(t, "s")
	dir := t.TempDir()

	m := h.mark()
	h.apply(dir, codeModeConfig(site, "mcp", "default_on", wikiAttachment))
	if got := strings.Join(h.writesSince(m, site), ","); !strings.HasSuffix(got, "POST mcp-servers/attach,PATCH code-mode") {
		t.Fatalf("writes (the attachment first): %s", got)
	}
	if _, b := h.lastRequest("PATCH"); fmt.Sprint(b) != "map[codeMode:default_on]" {
		t.Fatalf("write: %v", b)
	}
	if v := h.siteView(site); v["codeMode"] != "default_on" {
		t.Fatalf("view: %v", v)
	}
	h.noChanges(dir, "after create")

	h.mustCall(http.MethodPatch, h.path("sites/"+site+"/code-mode"), map[string]any{"codeMode": "enforced"})
	if code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false"); code != 2 || !strings.Contains(out, `"enforced" -> "default_on"`) {
		t.Fatalf("want the drift (%d):\n%s", code, out)
	}
	h.apply(dir, codeModeConfig(site, "mcp", "opt_in", wikiAttachment))
	if v := h.siteView(site); v["codeMode"] != "opt_in" {
		t.Fatalf("view: %v", v)
	}

	// Destroyed with its attachment: Code Mode goes off first (AuthProxy keeps the stored policy after a detach).
	m = h.mark()
	h.apply(dir, siteOn(site, "mcp", "https://mcp.example.com/mcp", ""))
	if got := strings.Join(h.writesSince(m, site), ","); got != "PATCH code-mode,POST mcp-servers/detach" {
		t.Fatalf("writes: %s", got)
	}
	if v := h.siteView(site); v["codeMode"] != "off" {
		t.Fatalf("view: %v", v)
	}
	h.noChanges(dir, "after the destroy")
}

// AuthProxy's two refusals, in Terraform's words; `off` is accepted everywhere.
func TestEndToEndSiteCodeModeRefusals(t *testing.T) {
	h := newHarness(t)
	site := testSiteSlug(t, "s")
	dir := t.TempDir()

	writeConfig(t, dir, codeModeConfig(site, "api", "opt_in", ""))
	if code, out := h.tf(dir, "apply", "-auto-approve", "-input=false"); code == 0 || !strings.Contains(flat(out), "not_federated") ||
		!strings.Contains(flat(out), "authproxy_site_mcp_server") {
		t.Fatalf("want not_federated with the hint (%d):\n%s", code, out)
	}
	h.apply(dir, codeModeConfig(site, "api", "off", ""))
	h.noChanges(dir, "off on an api site")

	if h.codeModeEligible(false) {
		t.Log("Code Mode can go on in this organization: not_eligible is tested against the fake only")
		h.apply(dir, codeModeConfig(site, "mcp", "off", wikiAttachment))
		return
	}
	writeConfig(t, dir, codeModeConfig(site, "mcp", "enforced", wikiAttachment))
	if code, out := h.tf(dir, "apply", "-auto-approve", "-input=false"); code == 0 ||
		!strings.Contains(flat(out), "no user has signed in to this organization yet") || !strings.Contains(flat(out), "not_eligible") {
		t.Fatalf("want not_eligible in plain words (%d):\n%s", code, out)
	}
	if v := h.siteView(site); v["codeMode"] != "off" {
		t.Fatalf("a refused write changes nothing: %v", v)
	}
	// The refused update left the state at `off`: putting `off` back is no change for Code Mode.
	m := h.mark()
	h.apply(dir, codeModeConfig(site, "mcp", "off", wikiAttachment))
	if got := strings.Join(h.writesSince(m, site), ","); strings.Contains(got, "code-mode") {
		t.Fatalf("writes: %s", got)
	}
	if code, out := h.tf(dir, "destroy", "-auto-approve", "-input=false"); code != 0 {
		t.Fatalf("destroy (%d):\n%s", code, out)
	}
}
