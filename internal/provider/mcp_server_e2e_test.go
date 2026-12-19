package provider

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func mcpConfig(body string) string {
	return `
resource "authproxy_mcp_server" "wiki" {
  slug = "wiki"
  name = "Wiki"` + body + `
}
`
}

const mcpBearer = `
  url              = "https://mcp.example.com/mcp"
  auth_type        = "bearer"
  token_wo         = "token-one"
  token_wo_version = 1`

// tokensSent: every `token` the provider sent to the MCP server API, in order.
func (h *harness) tokensSent() []string {
	h.rec.mu.Lock()
	defer h.rec.mu.Unlock()
	var out []string
	for i, b := range h.rec.bodies {
		if !strings.Contains(h.rec.requests[i], "/mcp-servers") {
			continue
		}
		if s, ok := b["token"].(string); ok && s != "" {
			out = append(out, s)
		}
	}
	return out
}

func noChanges(t *testing.T, h *harness, dir, when string) {
	t.Helper()
	if code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false"); code != 0 {
		t.Fatalf("%s: no changes expected (%d):\n%s", when, code, out)
	}
}

func readState(t *testing.T, dir string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "terraform.tfstate"))
	must(t, err)
	return string(raw)
}

func TestEndToEndMCPServerLifecycle(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	h.apply(dir, mcpConfig(mcpBearer+"\n  description = \"Team wiki\""))
	post, b := h.lastRequest("POST")
	if !strings.HasPrefix(post, "POST "+h.path("mcp-servers?")) || b["token"] != "token-one" || b["authType"] != "bearer" ||
		b["kind"] != "mcp" || b["url"] != "https://mcp.example.com/mcp" || b["description"] != "Team wiki" {
		t.Fatalf("create: %v", b)
	}
	for _, k := range []string{"identityHeaders", "identityAssertion", "timeoutMs", "toolFilter", "requiredScope", "tunnel", "spec"} {
		if _, sent := b[k]; sent {
			t.Fatalf("%s isn't configured, so it isn't sent: %v", k, b)
		}
	}
	noChanges(t, h, dir, "after create")
	if st := readState(t, dir); strings.Contains(st, "token-one") || !strings.Contains(st, `"identity_headers": true`) ||
		!strings.Contains(st, `"identity_jwt": true`) {
		t.Fatalf("state: no token, AuthProxy's identity default (on for an https URL you add):\n%s", st)
	}

	// Settings added, then removed: removed ones are sent as null; the token isn't sent again.
	full := mcpBearer + `
  timeout_ms     = 30000
  required_scope = "wiki:read"
  enabled        = false
  tool_filter = {
    mode  = "deny"
    tools = ["delete_page"]
  }`
	h.apply(dir, mcpConfig(full))
	_, b = h.lastRequest("PATCH")
	if b["timeoutMs"] != float64(30000) || b["requiredScope"] != "wiki:read" || b["enabled"] != false || b["description"] != "" {
		t.Fatalf("update: %v", b)
	}
	if f, _ := b["toolFilter"].(map[string]any); f["mode"] != "deny" {
		t.Fatalf("update toolFilter: %v", b)
	}
	noChanges(t, h, dir, "after the settings")
	h.apply(dir, mcpConfig(mcpBearer))
	_, b = h.lastRequest("PATCH")
	for _, k := range []string{"timeoutMs", "toolFilter", "requiredScope"} {
		if v, sent := b[k]; !sent || v != nil {
			t.Fatalf("%s removed: sent as null: %v", k, b)
		}
	}
	if b["enabled"] != true {
		t.Fatalf("enabled back to its default: %v", b)
	}
	noChanges(t, h, dir, "after the removal")
	if got := h.tokensSent(); len(got) != 1 {
		t.Fatalf("the token goes out on create only: %v", got)
	}

	// A rotation: the version changes, the token is sent.
	h.apply(dir, mcpConfig(strings.Replace(strings.Replace(mcpBearer, "token-one", "token-two", 1), "version = 1", "version = 2", 1)))
	if got := h.tokensSent(); len(got) != 2 || got[1] != "token-two" {
		t.Fatalf("rotation: %v", got)
	}
	rotated := strings.Replace(strings.Replace(mcpBearer, "token-one", "token-two", 1), "version = 1", "version = 2", 1)

	// Drift shows.
	h.mustCall("PATCH", h.path("mcp-servers/wiki"), map[string]any{"enabled": false})
	if code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false"); code != 2 || !strings.Contains(flat(out), "enabled = false -> true") {
		t.Fatalf("drift (%d):\n%s", code, out)
	}
	h.apply(dir, mcpConfig(rotated))

	// Import elsewhere: nothing to change but the version (not in AuthProxy: kept in state from the configuration).
	other := t.TempDir()
	writeConfig(t, other, mcpConfig(strings.Replace(rotated, "\n  token_wo_version = 2", "", 1)))
	if code, out := h.tf(other, "import", "-input=false", "authproxy_mcp_server.wiki", h.org+"/wiki"); code != 0 {
		t.Fatalf("import (%d):\n%s", code, out)
	}
	noChanges(t, h, other, "after import")
	h.tf(other, "state", "rm", "authproxy_mcp_server.wiki")

	// In use: the delete's 409 is shown, the server stays.
	h.setInUse("mcp-servers", "mcpServer", "wiki", true)
	code, out := h.tf(dir, "destroy", "-auto-approve", "-input=false")
	if code == 0 || !strings.Contains(flat(out), "in_use") {
		t.Fatalf("want the in_use error (%d):\n%s", code, out)
	}
	h.setInUse("mcp-servers", "mcpServer", "wiki", false)
	if code, out := h.tf(dir, "destroy", "-auto-approve", "-input=false"); code != 0 {
		t.Fatalf("destroy (%d):\n%s", code, out)
	}
	if del, _ := h.lastRequest("DELETE"); !strings.HasPrefix(del, "DELETE "+h.path("mcp-servers/wiki?confirm=wiki")) {
		t.Fatalf("delete: %s", del)
	}
}

// A move to another host sends the token again (AuthProxy refuses the move without it), and needs identity said again.
func TestEndToEndMCPServerMoveToAnotherHost(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	h.apply(dir, mcpConfig(mcpBearer))
	moved := strings.Replace(mcpBearer, "mcp.example.com", "wiki.example.org", 1)
	writeConfig(t, dir, mcpConfig(moved))
	code, out := h.tf(dir, "plan", "-input=false")
	if code == 0 || !strings.Contains(flat(out), "set identity_headers and identity_jwt explicitly") {
		t.Fatalf("want the identity refusal (%d):\n%s", code, out)
	}
	h.apply(dir, mcpConfig(moved+"\n  identity_headers = true\n  identity_jwt = false"))
	_, b := h.lastRequest("PATCH")
	if b["url"] != "https://wiki.example.org/mcp" || b["token"] != "token-one" || b["identityHeaders"] != true {
		t.Fatalf("move: %v", b)
	}
	if a, _ := b["identityAssertion"].(map[string]any); a["method"] != "none" {
		t.Fatalf("move: %v", b)
	}
	noChanges(t, h, dir, "after the move")

	// A path change on the same host sends neither.
	h.apply(dir, mcpConfig(strings.Replace(moved, "/mcp\"", "/v2/mcp\"", 1)+"\n  identity_headers = true\n  identity_jwt = false"))
	_, b = h.lastRequest("PATCH")
	if _, sent := b["token"]; sent || b["url"] != "https://wiki.example.org/v2/mcp" {
		t.Fatalf("same host: %v", b)
	}
}

// The signed identity JWT's settings, and its removal back to the defaults.
func TestEndToEndMCPServerIdentityJWT(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	cfg := `
  url                      = "https://mcp.example.com/mcp"
  identity_headers         = false
  identity_jwt             = true
  identity_jwt_header_name = "X-Wiki-Identity"
  identity_jwt_audience    = "wiki"
  identity_jwt_ttl_seconds = 300`
	h.apply(dir, mcpConfig(cfg))
	_, b := h.lastRequest("POST")
	a, _ := b["identityAssertion"].(map[string]any)
	conf, _ := a["config"].(map[string]any)
	if b["identityHeaders"] != false || a["method"] != "signed_jwt" || conf["headerName"] != "X-Wiki-Identity" ||
		conf["audience"] != "wiki" || conf["ttlSeconds"] != float64(300) {
		t.Fatalf("create: %v", b)
	}
	noChanges(t, h, dir, "after create")
	h.apply(dir, mcpConfig("\n  url = \"https://mcp.example.com/mcp\"\n  identity_headers = false\n  identity_jwt = true"))
	_, b = h.lastRequest("PATCH")
	a, _ = b["identityAssertion"].(map[string]any)
	conf, _ = a["config"].(map[string]any)
	if _, sent := conf["audience"]; sent || conf["headerName"] != defaultAssertionHeader || conf["ttlSeconds"] != float64(120) {
		t.Fatalf("back to the defaults: %v", b)
	}
	noChanges(t, h, dir, "after the defaults")
	if st := readState(t, dir); !strings.Contains(st, `"identity_jwt_audience": null`) {
		t.Fatalf("state:\n%s", st)
	}
}

// An OpenAPI API from an inline document: the base URL from the spec's first server, the spec sent only when it changes.
func TestEndToEndMCPServerOpenAPI(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	spec := func(title string) string {
		return `{"openapi":"3.0.3","info":{"title":"` + title + `","version":"1.0.0"},"servers":[{"url":"https://api.example.com"}],` +
			`"paths":{"/pages":{"get":{"operationId":"list_pages","responses":{"200":{"description":"ok"}}}}}}`
	}
	hcl := func(title string) string {
		return "\n  kind = \"openapi\"\n  identity_headers = false\n  identity_jwt = false\n  spec_document = jsonencode(jsondecode(<<-EOT\n" +
			spec(title) + "\nEOT\n))"
	}
	h.apply(dir, mcpConfig(hcl("Wiki")))
	_, b := h.lastRequest("POST")
	if s, _ := b["spec"].(map[string]any); b["kind"] != "openapi" || !strings.Contains(s["document"].(string), `"list_pages"`) {
		t.Fatalf("create: %v", b)
	}
	if _, sent := b["url"]; sent {
		t.Fatalf("no url: the spec's: %v", b)
	}
	if st := readState(t, dir); !strings.Contains(st, `"url": "https://api.example.com"`) {
		t.Fatalf("state:\n%s", st)
	}
	noChanges(t, h, dir, "after create")
	h.apply(dir, mcpConfig(hcl("Wiki")+"\n  description = \"Pages\""))
	if _, b = h.lastRequest("PATCH"); b["spec"] != nil {
		t.Fatalf("an unchanged spec isn't sent (it would be compiled again): %v", b)
	}
	h.apply(dir, mcpConfig(hcl("Wiki v2")))
	if _, b = h.lastRequest("PATCH"); b["spec"] == nil {
		t.Fatalf("a changed spec is sent: %v", b)
	}
	noChanges(t, h, dir, "after the new spec")
	// An import can't read the inline document back: it plans spec_document once, nothing else.
	other := t.TempDir()
	writeConfig(t, other, mcpConfig(hcl("Wiki v2")))
	if code, out := h.tf(other, "import", "-input=false", "authproxy_mcp_server.wiki", h.org+"/wiki"); code != 0 {
		t.Fatalf("import (%d):\n%s", code, out)
	}
	code, out := h.tf(other, "plan", "-input=false")
	if code != 0 || !strings.Contains(flat(out), "+ spec_document") || !strings.Contains(flat(out), "1 to change") {
		t.Fatalf("import plans spec_document (%d):\n%s", code, out)
	}
	h.tf(other, "state", "rm", "authproxy_mcp_server.wiki")
}

// A new spec keeps the base URL (AuthProxy takes the spec's server on create only), so it is no move to another host:
// AuthProxy's identity default needs no restating.
func TestEndToEndMCPServerOpenAPISpecChangeKeepsURL(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	hcl := func(title string) string {
		return "\n  kind = \"openapi\"\n  spec_document = jsonencode({ openapi = \"3.0.3\", info = { title = \"" + title + "\", version = \"1\" }, " +
			"servers = [{ url = \"https://api.example.com\" }], paths = { \"/pages\" = { get = { operationId = \"list_pages\", " +
			"responses = { \"200\" = { description = \"ok\" } } } } } })"
	}
	h.apply(dir, mcpConfig(hcl("Wiki")))
	if st := readState(t, dir); !strings.Contains(st, `"identity_headers": true`) {
		t.Fatalf("state: AuthProxy's identity default:\n%s", st)
	}
	writeConfig(t, dir, mcpConfig(hcl("Wiki v2")))
	code, out := h.tf(dir, "plan", "-input=false")
	if code != 0 || strings.Contains(flat(out), "url") && strings.Contains(flat(out), "known after apply") {
		t.Fatalf("a spec change plans no new url (%d):\n%s", code, out)
	}
	h.apply(dir, mcpConfig(hcl("Wiki v2")))
	noChanges(t, h, dir, "after the new spec")
}

// Token exchange: the target block round-trips, and goes with auth_type token_exchange.
func TestEndToEndMCPServerTokenExchange(t *testing.T) {
	h := newHarness(t)
	h.ensure("identity-providers", "tf-mcp-okta", map[string]any{"name": "Okta MCP", "issuer": "https://okta.example.com",
		"clientId": "client", "clientSecret": "secret", "tokenExchange": map[string]any{"retainUserTokens": true}})
	dir := t.TempDir()
	cfg := `
  url       = "https://mcp.example.com/mcp"
  auth_type = "token_exchange"
  token_exchange = {
    identity_provider = "tf-mcp-okta"
    subject           = "idp_token"
    profile           = "rfc8693"
    audience          = "api://wiki"
    resource          = ["https://mcp.example.com"]
    header_name       = "X-Wiki-Token"
  }`
	h.apply(dir, mcpConfig(cfg))
	_, b := h.lastRequest("POST")
	te, _ := b["tokenExchange"].(map[string]any)
	if b["authType"] != "token_exchange" || te["identityProvider"] != "tf-mcp-okta" || te["audience"] != "api://wiki" || te["headerName"] != "X-Wiki-Token" {
		t.Fatalf("create: %v", b)
	}
	if _, sent := te["scope"]; sent {
		t.Fatalf("an unset field isn't sent: %v", te)
	}
	noChanges(t, h, dir, "after create")
	// Back to no auth: the block goes too.
	h.apply(dir, mcpConfig("\n  url = \"https://mcp.example.com/mcp\""))
	_, b = h.lastRequest("PATCH")
	if b["authType"] != "none" || b["tokenExchange"] != nil {
		t.Fatalf("update: %v", b)
	}
	noChanges(t, h, dir, "after none")
}

// A shared secret AuthProxy generates is not stored; a given one is sent; the header round-trips.
func TestEndToEndMCPServerSharedSecret(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	writeConfig(t, dir, mcpConfig("\n  url = \"https://mcp.example.com/mcp\"\n  auth_type = \"shared_secret\"\n  secret_header_name = \"X-Wiki-Secret\""))
	code, out := h.tf(dir, "apply", "-auto-approve", "-input=false")
	if code != 0 || !strings.Contains(flat(out), "AuthProxy generates the shared secret") {
		t.Fatalf("want a warning (%d):\n%s", code, out)
	}
	if st := readState(t, dir); strings.Contains(st, "revealed") || !strings.Contains(st, `"secret_header_name": "X-Wiki-Secret"`) {
		t.Fatalf("state:\n%s", st)
	}
	noChanges(t, h, dir, "after create")
	secret := strings.Repeat("s", 40)
	h.apply(dir, mcpConfig("\n  url = \"https://mcp.example.com/mcp\"\n  auth_type = \"shared_secret\"\n  token_wo = \""+secret+"\"\n  token_wo_version = 1"))
	_, b := h.lastRequest("PATCH")
	if b["token"] != secret || b["secretHeaderName"] != defaultSecretHeader {
		t.Fatalf("update: %v", b)
	}
	noChanges(t, h, dir, "after the secret")
}

// An API key in a header.
func TestEndToEndMCPServerAPIKey(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	cfg := "\n  url = \"https://mcp.example.com/mcp\"\n  auth_type = \"api_key\"\n  api_key_in = \"header\"\n  api_key_name = \"X-Api-Key\"\n  token_wo = \"key-one\""
	h.apply(dir, mcpConfig(cfg))
	_, b := h.lastRequest("POST")
	if b["apiKeyIn"] != "header" || b["apiKeyName"] != "X-Api-Key" || b["token"] != "key-one" {
		t.Fatalf("create: %v", b)
	}
	noChanges(t, h, dir, "after create")
	// Back to a bearer token: the auth type changes, so the token is sent again.
	h.apply(dir, mcpConfig("\n  url = \"https://mcp.example.com/mcp\"\n  auth_type = \"bearer\"\n  token_wo = \"bearer-one\""))
	_, b = h.lastRequest("PATCH")
	if b["token"] != "bearer-one" || b["apiKeyIn"] != nil {
		t.Fatalf("update: %v", b)
	}
	noChanges(t, h, dir, "after bearer")
}

// Through AuthProxy Tunnel: no public URL; then back to a public URL.
func TestEndToEndMCPServerTunnel(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	cfg := `
  identity_headers = false
  identity_jwt     = false
  tunnel = {
    path           = "/mcp"
    local_url_hint = "http://localhost:3000"
  }`
	h.apply(dir, mcpConfig(cfg))
	_, b := h.lastRequest("POST")
	if t2, _ := b["tunnel"].(map[string]any); t2["path"] != "/mcp" || t2["localUrlHint"] != "http://localhost:3000" || b["url"] != nil {
		t.Fatalf("create: %v", b)
	}
	if st := readState(t, dir); !strings.Contains(st, `"url": "https://tunnel.authproxy.internal/mcp"`) {
		t.Fatalf("state:\n%s", st)
	}
	noChanges(t, h, dir, "after create")
	importNoChanges(t, h, mcpConfig(cfg))
	// The hint alone: the URL doesn't change.
	hinted := strings.Replace(mcpConfig(cfg), "localhost:3000", "localhost:4000", 1)
	writeConfig(t, dir, hinted)
	if code, out := h.tf(dir, "plan", "-input=false"); code != 0 || strings.Contains(flat(out), "url = (known after apply)") ||
		strings.Contains(flat(out), "~ url") {
		t.Fatalf("a hint change plans no new url (%d):\n%s", code, out)
	}
	h.apply(dir, hinted)
	// Another path, the hint removed.
	h.apply(dir, strings.Replace(mcpConfig(cfg), `path           = "/mcp"`+"\n    local_url_hint = \"http://localhost:3000\"", `path = "/v2"`, 1))
	_, b = h.lastRequest("PATCH")
	if t2, _ := b["tunnel"].(map[string]any); t2["path"] != "/v2" || t2["localUrlHint"] != nil {
		t.Fatalf("path: %v", b)
	}
	noChanges(t, h, dir, "after the path")
	// Back to a public URL.
	h.apply(dir, mcpConfig("\n  url = \"https://mcp.example.com/mcp\"\n  identity_headers = false\n  identity_jwt = false"))
	_, b = h.lastRequest("PATCH")
	if t2, _ := b["tunnel"].(map[string]any); t2["disable"] != true || b["url"] != "https://mcp.example.com/mcp" {
		t.Fatalf("back: %v", b)
	}
	noChanges(t, h, dir, "after the switch back")
}

func TestEndToEndMCPServerDeletedOutsideIsCreatedAgain(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	h.apply(dir, mcpConfig(mcpBearer))
	h.deleteOutside("mcp-servers", "wiki")
	h.apply(dir, mcpConfig(mcpBearer))
	if got := h.tokensSent(); len(got) != 2 {
		t.Fatalf("the re-create sends the token: %v", got)
	}
	noChanges(t, h, dir, "after the re-create")
}

func TestEndToEndMCPServerPlanChecks(t *testing.T) {
	h := newHarness(t)
	url := "\n  url = \"https://mcp.example.com/mcp\""
	for _, c := range []struct{ body, msg string }{
		{"", "an mcp server needs url (or tunnel)"},
		{url + "\n  tunnel = {}", "give url or tunnel, not both"},
		{url + "\n  spec_url = \"https://example.com/openapi.json\"", `are for kind "openapi" only`},
		{"\n  kind = \"openapi\"", "needs exactly one of spec_url and spec_document"},
		{"\n  kind = \"openapi\"\n  spec_url = \"https://example.com/o.json\"\n  auth_type = \"bearer\"\n  token_wo = \"t\"", "give the API base URL in url"},
		{url + "\n  auth_type = \"bearer\"", `auth_type "bearer" needs token_wo`},
		{url + "\n  token_wo = \"t\"", `token_wo and token_wo_version are for auth_type`},
		{url + "\n  auth_type = \"bearer\"\n  token_wo_version = 1", "rotates token_wo: set token_wo too"},
		{url + "\n  auth_type = \"shared_secret\"\n  token_wo = \"short\"", "a shared secret needs at least 32 characters"},
		{url + "\n  auth_type = \"api_key\"\n  token_wo = \"k\"", "needs api_key_in and api_key_name"},
		{url + "\n  auth_type = \"api_key\"\n  token_wo = \"k\"\n  api_key_in = \"query\"\n  api_key_name = \"key\"", `a query-string key is only for kind "openapi"`},
		{url + "\n  auth_type = \"api_key\"\n  token_wo = \"k\"\n  api_key_in = \"header\"\n  api_key_name = \"Cookie\"", "cannot carry an API key"},
		{url + "\n  api_key_name = \"key\"", `are for auth_type "api_key"`},
		{url + "\n  secret_header_name = \"X-Other\"", `is for auth_type "shared_secret"`},
		{url + "\n  secret_header_name = \"x-authproxy-secret\"\n  auth_type = \"shared_secret\"", "write the default as X-AuthProxy-Secret"},
		{url + "\n  auth_type = \"shared_secret\"\n  secret_header_name = \"X-Auth-Email\"", "is reserved"},
		{url + "\n  auth_type = \"token_exchange\"", `goes with auth_type "token_exchange"`},
		{url + "\n  token_exchange = { identity_provider = \"okta\", subject = \"idp_token\", profile = \"rfc8693\", audience = \"a\" }", `goes with auth_type "token_exchange"`},
		{url + "\n  auth_type = \"token_exchange\"\n  token_exchange = { identity_provider = \"okta\", subject = \"idp_token\", profile = \"rfc8693\" }", "set at least one of audience, resource or scope"},
		{url + "\n  auth_type = \"token_exchange\"\n  token_exchange = { identity_provider = \"okta\", subject = \"authproxy_jwt\", profile = \"entra_obo\", scope = \"s\" }", "Entra on-behalf-of needs the user's IdP token"},
		{url + "\n  auth_type = \"token_exchange\"\n  token_exchange = { identity_provider = \"okta\", subject = \"idp_token\", profile = \"jwt_bearer\", audience = \"a\" }", "needs the AuthProxy-signed JWT"},
		{url + "\n  auth_type = \"token_exchange\"\n  token_exchange = { identity_provider = \"okta\", subject = \"idp_token\", profile = \"rfc8693\", audience = \"a\", subject_audience = \"x\" }", "only for subject authproxy_jwt"},
		{url + "\n  auth_type = \"connection\"", `user_connection block goes with auth_type "connection"`},
		{"\n  auth_type = \"connection\"\n  user_connection = { provider = \"github\" }\n  tunnel = {}", "a connection server calls a third-party API"},
		{url + "\n  identity_jwt = false\n  identity_jwt_ttl_seconds = 300", "need identity_jwt = true"},
		{url + "\n  identity_jwt_ttl_seconds = 300", "need identity_jwt = true"},
		{"\n  url = \"https://api.github.com/mcp\"\n  auth_type = \"connection\"\n  user_connection = { provider = \"gh\", required_scopes = [\"repo\", \"repo\"] }", "is listed twice"},
		{url + "\n  auth_type = \"shared_secret\"\n  token_wo = \"" + strings.Repeat("\U0001F600", 10) + "\"", "a shared secret needs at least 32 characters"},
		{"\n  url = \"http://mcp.example.com/mcp\"\n  identity_headers = true", "the user's identity is sent only over https"},
		{"\n  url = \"http://mcp.example.com/mcp\"\n  auth_type = \"shared_secret\"", "a shared secret is sent only over https"},
		{"\n  url = \" https://mcp.example.com\"", "must not start or end with whitespace"},
		{"\n  tunnel = { path = \"/mcp/\" }", `must not end with "/"`},
		{"\n  tunnel = { path = \"mcp\" }", `must start with "/"`},
		{"\n  tunnel = { local_url_hint = \"http://user:pw@localhost:3000\" }", "must not contain a user name or password"},
		{url + "\n  timeout_ms = 500", "must be from 1000 to 120000"},
		{url + "\n  kind = \"graphql\"", "must be one of"},
	} {
		dir := t.TempDir()
		writeConfig(t, dir, mcpConfig(c.body))
		code, out := h.tf(dir, "plan", "-input=false")
		if code == 0 || !strings.Contains(flat(out), c.msg) {
			t.Fatalf("%q: want a plan error mentioning %q (%d):\n%s", c.body, c.msg, code, out)
		}
	}
	if h.count("POST") != 0 {
		t.Fatal("nothing must be sent")
	}
}

func TestEndToEndMCPServerInAHiddenOrganizationIsAnError(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	h.apply(dir, mcpConfig(mcpBearer))
	h.hideOrg(true)
	code, out := h.tf(dir, "plan", "-input=false")
	if code == 0 || !strings.Contains(flat(out), "can't find the organization") {
		t.Fatalf("want an error, not a re-create (%d):\n%s", code, out)
	}
	h.hideOrg(false)
}

// Each user's own connection token (ADR-049): the link round-trips; a connection server gets no identity by default.
func TestEndToEndMCPServerUserConnection(t *testing.T) {
	h := newHarness(t)
	h.ensure("connection-providers", "tf-mcp-gh", map[string]any{"template": "github", "name": "GitHub MCP", "clientId": "client",
		"clientSecret": "secret"})
	dir := t.TempDir()
	cfg := `
  url       = "https://api.github.com/mcp"
  auth_type = "connection"
  user_connection = {
    provider        = "tf-mcp-gh"
    required_scopes = ["repo"]
  }`
	h.apply(dir, mcpConfig(cfg))
	_, b := h.lastRequest("POST")
	c, _ := b["connection"].(map[string]any)
	if b["authType"] != "connection" || c["provider"] != "tf-mcp-gh" || c["headerName"] != "Authorization" || c["scheme"] != "Bearer" {
		t.Fatalf("create: %v", b)
	}
	if _, sent := b["token"]; sent {
		t.Fatalf("no token: %v", b)
	}
	noChanges(t, h, dir, "after create")
	if st := readState(t, dir); !strings.Contains(st, `"identity_headers": false`) {
		t.Fatalf("state: a connection server gets no identity by default:\n%s", st)
	}
	h.apply(dir, strings.Replace(mcpConfig(cfg), `required_scopes = ["repo"]`, `scheme = "token"`, 1))
	_, b = h.lastRequest("PATCH")
	if c, _ = b["connection"].(map[string]any); c["scheme"] != "token" || len(c["requiredScopes"].([]any)) != 0 {
		t.Fatalf("update: %v", b)
	}
	noChanges(t, h, dir, "after the scheme")
	final := strings.Replace(mcpConfig(cfg), `required_scopes = ["repo"]`, `scheme = "token"`, 1)
	h.apply(dir, strings.Replace(final, `name = "Wiki"`, `name = "GitHub"`, 1))
	if _, b = h.lastRequest("PATCH"); b["connection"] != nil || b["authType"] != nil {
		t.Fatalf("an unrelated change doesn't resend the link: %v", b)
	}
	importNoChanges(t, h, strings.Replace(final, `name = "Wiki"`, `name = "GitHub"`, 1))
}

// importNoChanges imports the server into a fresh directory with the same configuration and expects no changes.
func importNoChanges(t *testing.T, h *harness, config string) {
	t.Helper()
	other := t.TempDir()
	writeConfig(t, other, config)
	if code, out := h.tf(other, "import", "-input=false", "authproxy_mcp_server.wiki", h.org+"/wiki"); code != 0 {
		t.Fatalf("import (%d):\n%s", code, out)
	}
	noChanges(t, h, other, "after import")
	h.tf(other, "state", "rm", "authproxy_mcp_server.wiki")
}

// Review #7 finding 1: with identity_jwt never set, the JWT's settings are AuthProxy's, changed outside or left from an
// earlier configuration: Terraform leaves them as they are (no plan back to the defaults, no inconsistent result).
func TestEndToEndMCPServerJWTSettingsLeftAloneWhenUnset(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	url := "\n  url = \"https://mcp.example.com/mcp\""
	h.apply(dir, mcpConfig(url))
	h.mustCall("PATCH", h.path("mcp-servers/wiki"), map[string]any{"identityAssertion": map[string]any{"method": "signed_jwt",
		"config": map[string]any{"ttlSeconds": 600}}})
	noChanges(t, h, dir, "after the dashboard's ttl")
	h.apply(dir, mcpConfig(url+"\n  description = \"x\""))
	if st := readState(t, dir); !strings.Contains(st, `"identity_jwt_ttl_seconds": 600`) {
		t.Fatalf("state keeps AuthProxy's ttl:\n%s", st)
	}

	// Scenario B: identity_jwt and its ttl set, then both lines removed.
	dir2 := t.TempDir()
	h.deleteOutside("mcp-servers", "wiki")
	h.apply(dir2, mcpConfig(url+"\n  identity_jwt = true\n  identity_jwt_ttl_seconds = 300"))
	writeConfig(t, dir2, mcpConfig(url))
	noChanges(t, h, dir2, "after removing identity_jwt and its ttl")
	h.apply(dir2, mcpConfig(url+"\n  description = \"y\""))
	if _, b := h.lastRequest("PATCH"); b["identityAssertion"] != nil {
		t.Fatalf("an unset identity_jwt isn't sent: %v", b)
	}
	h.tf(dir, "state", "rm", "authproxy_mcp_server.wiki")
}

// Review #7 finding 3: an unrelated change doesn't send the auth settings again (AuthProxy would re-check them against
// the identity provider, the connection provider and every attached site).
func TestEndToEndMCPServerUnrelatedChangeKeepsAuthUnsent(t *testing.T) {
	h := newHarness(t)
	h.ensure("identity-providers", "tf-mcp-okta2", map[string]any{"name": "Okta MCP 2", "issuer": "https://okta.example.com",
		"clientId": "client", "clientSecret": "secret", "tokenExchange": map[string]any{"retainUserTokens": true}})
	dir := t.TempDir()
	cfg := `
  url              = "https://mcp.example.com/mcp"
  identity_headers = false
  identity_jwt     = false
  auth_type        = "token_exchange"
  token_exchange = {
    identity_provider = "tf-mcp-okta2"
    subject           = "authproxy_jwt"
    profile           = "rfc8693"
    audience          = "api://wiki"
  }`
	h.apply(dir, mcpConfig(cfg))
	h.apply(dir, mcpConfig(cfg+"\n  description = \"renamed\""))
	_, b := h.lastRequest("PATCH")
	for _, k := range []string{"authType", "tokenExchange", "connection"} {
		if _, sent := b[k]; sent {
			t.Fatalf("%s isn't sent on an unrelated change: %v", k, b)
		}
	}
	// A host move sends the target again (AuthProxy refuses a move without it), and the target change too.
	h.apply(dir, mcpConfig(strings.Replace(cfg, "mcp.example.com", "wiki.example.org", 1)))
	if _, b = h.lastRequest("PATCH"); b["tokenExchange"] == nil {
		t.Fatalf("a host move sends the target: %v", b)
	}
	moved := strings.Replace(cfg, "mcp.example.com", "wiki.example.org", 1)
	h.apply(dir, mcpConfig(strings.Replace(moved, "api://wiki", "api://wiki2", 1)))
	if _, b = h.lastRequest("PATCH"); b["tokenExchange"] == nil {
		t.Fatalf("a changed target is sent: %v", b)
	}
	importNoChanges(t, h, mcpConfig(strings.Replace(moved, "api://wiki", "api://wiki2", 1)))
}

// Review #7 finding 4: removing the tunnel of an OpenAPI API needs url, refused at plan time.
func TestEndToEndMCPServerOpenAPITunnelRemovalNeedsURL(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	spec := "\n  kind = \"openapi\"\n  identity_headers = false\n  identity_jwt = false\n  spec_document = jsonencode({ openapi = \"3.0.3\", " +
		"info = { title = \"W\", version = \"1\" }, servers = [{ url = \"https://api.example.com\" }], paths = { \"/p\" = { get = { " +
		"operationId = \"list\", responses = { \"200\" = { description = \"ok\" } } } } } })"
	h.apply(dir, mcpConfig(spec+"\n  tunnel = { path = \"/api\" }"))
	writeConfig(t, dir, mcpConfig(spec))
	code, out := h.tf(dir, "plan", "-input=false")
	if code == 0 || !strings.Contains(flat(out), "removing the tunnel needs url") {
		t.Fatalf("want the plan error (%d):\n%s", code, out)
	}
}

// Switching to a shared secret without token_wo: AuthProxy generates it (a warning, nothing stored); a later host move
// then needs token_wo (the generated secret never follows a URL either).
func TestEndToEndMCPServerSwitchToGeneratedSharedSecret(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	h.apply(dir, mcpConfig("\n  url = \"https://mcp.example.com/mcp\"\n  identity_headers = false\n  identity_jwt = false"))
	writeConfig(t, dir, mcpConfig("\n  url = \"https://mcp.example.com/mcp\"\n  identity_headers = false\n  identity_jwt = false\n  auth_type = \"shared_secret\""))
	code, out := h.tf(dir, "apply", "-auto-approve", "-input=false")
	if code != 0 || !strings.Contains(flat(out), "AuthProxy generates the shared secret") {
		t.Fatalf("want the warning (%d):\n%s", code, out)
	}
	if st := readState(t, dir); strings.Contains(st, "minted") {
		t.Fatalf("nothing stored:\n%s", st)
	}
	writeConfig(t, dir, mcpConfig("\n  url = \"https://wiki.example.org/mcp\"\n  identity_headers = false\n  identity_jwt = false\n  auth_type = \"shared_secret\""))
	if code, out = h.tf(dir, "plan", "-input=false"); code == 0 || !strings.Contains(flat(out), "moves to another host") {
		t.Fatalf("a move needs token_wo (%d):\n%s", code, out)
	}
}
