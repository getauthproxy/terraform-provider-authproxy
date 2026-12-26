package provider

import (
	"net/http"
	"strings"
	"testing"
)

func identityConfig(rest string) string {
	return `resource "authproxy_service_account" "ci" {
  name = "CI"
  slug = "ci"
}
` + rest
}

func identityBlock(rest string) string {
	return identityConfig("resource \"authproxy_service_account_workload_identity\" \"x\" {\n  service_account = authproxy_service_account.ci.slug\n" + rest + "\n}\n")
}

func (h *harness) identities() []any {
	return h.mustCall(http.MethodGet, h.path("service-accounts/ci"), nil)["serviceAccount"].(map[string]any)["federatedCredentials"].([]any)
}

const (
	presetIdentity = "  name   = \"Deploy\"\n  preset = \"github-actions\"\n  fields = { repositoryOwnerId = \"123456\", repositoryId = \"456789\", environment = \"production\" }"
	rawIdentity    = "  name     = \"Runner\"\n  issuer   = \"https://issuer.example.com\"\n  audience = \"https://acme.example.com\"\n"
)

func TestEndToEndWorkloadIdentity(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	const address = "authproxy_service_account_workload_identity.x"
	h.apply(dir, identityBlock(presetIdentity))
	h.planIsEmpty(dir)
	first := h.identities()[0].(map[string]any)
	if !strings.Contains(first["claimMatch"].(string), "123456") || first["enabled"] != true || first["audience"] == "" {
		t.Fatalf("identity: %v", first)
	}
	id := first["id"].(string)
	h.importedAgain(dir, address, h.org+"/ci/"+id)
	h.planIsEmpty(dir)

	// Off and on in place, whoever switched it; any other change is a new identity, and the old one is gone.
	h.apply(dir, identityBlock(presetIdentity+"\n  enabled = false"))
	h.planIsEmpty(dir)
	h.mustCall(http.MethodPost, h.path("service-accounts/ci/federated-identities/toggle"), map[string]any{"id": id, "enabled": true})
	if code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false"); code != 2 || !strings.Contains(out, "will be updated in-place") {
		t.Fatalf("drift (%d):\n%s", code, out)
	}
	h.apply(dir, identityBlock(presetIdentity+"\n  enabled = false"))
	if v := h.identities()[0].(map[string]any); v["id"] != id || v["enabled"] != false {
		t.Fatalf("switched off: %v", v)
	}
	h.apply(dir, identityBlock(strings.Replace(presetIdentity, "production", "staging", 1)))
	h.planIsEmpty(dir)
	if l := h.identities(); len(l) != 1 || l[0].(map[string]any)["id"] == id || !strings.Contains(l[0].(map[string]any)["claimMatch"].(string), "staging") {
		t.Fatalf("replaced: %v", l)
	}

	// Revoked in the dashboard: made again.
	h.mustCall(http.MethodPost, h.path("service-accounts/ci/federated-identities/revoke"), map[string]any{"id": h.identities()[0].(map[string]any)["id"]})
	if code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false"); code != 2 || !strings.Contains(out, "will be created") {
		t.Fatalf("revoked (%d):\n%s", code, out)
	}

	// Raw conditions, made off; then nothing left.
	h.apply(dir, identityBlock(rawIdentity+"  subject_pattern = \"job:*\"\n  claims = { team = \"platform\", note = \"a=b\" }\n  scopes = \"mcp:use api:deploy\"\n  enabled = false"))
	h.planIsEmpty(dir)
	raw := h.identities()[0].(map[string]any)
	if raw["enabled"] != false || raw["subjectPattern"] != "job:*" || !strings.Contains(raw["claimMatch"].(string), "a=b") || raw["scopes"] != "mcp:use api:deploy" {
		t.Fatalf("raw: %v", raw)
	}
	h.importedAgain(dir, address, h.org+"/ci/"+raw["id"].(string))
	h.planIsEmpty(dir)
	h.apply(dir, identityBlock(rawIdentity+"  claims = { team = \"platform\" }"))
	h.planIsEmpty(dir)
	h.apply(dir, identityConfig(""))
	if l := h.identities(); len(l) != 0 {
		t.Fatalf("destroy left %v", l)
	}
}

// The raw form of what a preset would write reads as that preset after an import: not a reason to replace it.
func TestEndToEndWorkloadIdentityWrittenRawReadsAsAPreset(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	h.apply(dir, identityBlock(presetIdentity))
	v := h.identities()[0].(map[string]any)
	cfg := identityBlock("  name = \"Deploy\"\n  issuer = \"" + v["issuer"].(string) + "\"\n  audience = \"" + v["audience"].(string) +
		"\"\n  claims = { repository_owner_id = \"123456\", repository_id = \"456789\", environment = \"production\" }")
	writeConfig(t, dir, cfg)
	if code, out := h.tf(dir, "plan", "-input=false"); code != 0 || strings.Contains(out, "must be replaced") {
		t.Fatalf("(%d):\n%s", code, out)
	}
	h.apply(dir, cfg)
	h.planIsEmpty(dir)
	if h.identities()[0].(map[string]any)["id"] != v["id"] {
		t.Fatal("the identity was replaced")
	}
}

func TestEndToEndWorkloadIdentityChecks(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	for cfg, want := range map[string]string{
		rawIdentity: "without a condition, every workload of the issuer would match",
		"  name = \"x\"\n  issuer = \"https://i.example.com\"\n  claims = { a = \"b\" }":                       "is required without a preset",
		presetIdentity + "\n  claims = { a = \"b\" }":                                                          "not both",
		rawIdentity + "  fields = { a = \"b\" }\n  subject_pattern = \"x\"":                                    "only with a preset",
		"  name = \"x\"\n  issuer = \"https://i.example.com/\"\n  audience = \"a\"\n  subject_pattern = \"x\"": "trailing slash",
		rawIdentity + "  claims = { \"authproxy:x\" = \"b\" }":                                                 "reserved",
		"  name = \"x\"\n  issuer = \"http://i.example.com\"\n  audience = \"a\"\n  subject_pattern = \"x\"":   "https:// URL",
	} {
		writeConfig(t, dir, identityBlock(cfg))
		if code, out := h.tf(dir, "plan", "-input=false"); code == 0 || !strings.Contains(oneLine(out), want) {
			t.Fatalf("%q: want %q (%d):\n%s", cfg, want, code, out)
		}
	}
	// Every repository of an owner: only when the configuration says so.
	wide := "  name = \"x\"\n  preset = \"github-actions\"\n  fields = { repositoryOwnerId = \"123456\" }\n"
	writeConfig(t, dir, identityBlock(wide))
	if code, out := h.tf(dir, "apply", "-auto-approve", "-input=false"); code == 0 || !strings.Contains(oneLine(out), "every repository of this owner") {
		t.Fatalf("(%d):\n%s", code, out)
	}
	h.apply(dir, identityBlock(wide+"  acknowledge_tenant_wide = true"))
	h.planIsEmpty(dir)
	h.apply(dir, identityConfig(""))
	// Refused by AuthProxy: the reason, and nothing in the state.
	writeConfig(t, dir, identityBlock("  name = \"x\"\n  preset = \"github-actions\"\n  fields = { environment = \"production\" }"))
	if code, out := h.tf(dir, "apply", "-auto-approve", "-input=false"); code == 0 || strings.Contains(readState(t, dir), "workload_identity") {
		t.Fatalf("(%d):\n%s", code, out)
	}
}

func destinationConfig(rest string) string {
	return "resource \"authproxy_export_destination\" \"x\" {\n  name = \"SIEM\"\n  slug = \"siem\"\n" + rest + "\n}\n"
}

func (h *harness) destination() map[string]any {
	return h.mustCall(http.MethodGet, h.path("export-destinations/siem"), nil)["exportDestination"].(map[string]any)
}

func TestEndToEndExportDestinationWebhook(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	const address = "authproxy_export_destination.x"
	cfg := func(url, rest string) string {
		return destinationConfig("  url_wo = \"" + url + "\"\n  datasets = [\"signins\", \"audit\"]\n" + rest)
	}
	const hook = "https://siem.example.com/in/url-s3cret"
	const header = "  headers = [{ name = \"Authorization\", value_wo = \"Bearer header-s3cret\" }]\n"
	out := h.apply(dir, cfg(hook, header+"  paused = true"))
	h.planIsEmpty(dir)
	if !strings.Contains(out, "signing secret isn't stored") || strings.Contains(out, "s3cret") {
		t.Fatalf("output:\n%s", out)
	}
	if d := h.destination(); d["status"] != "paused" || d["authHeaderName"] != "Authorization" || d["host"] != "siem.example.com" || d["sites"] != nil {
		t.Fatalf("destination: %v", d)
	}
	if st := readState(t, dir); strings.Contains(st, "s3cret") || strings.Contains(st, "whsec_") {
		t.Fatalf("a secret is in the state:\n%s", st)
	}
	h.importedAgain(dir, address, h.org+"/siem")
	h.planIsEmpty(dir)

	// Secrets go out only when they must: not with another setting, again with their version.
	h.apply(dir, cfg(hook, header+"  gzip = true"))
	if _, b := h.lastRequest(http.MethodPatch); b["url"] != nil || b["authHeader"] != nil || b["status"] != "active" || b["gzip"] != true {
		t.Fatalf("sent %v", b)
	}
	h.apply(dir, cfg(hook+"2", header+"  url_wo_version = 2"))
	if _, b := h.lastRequest(http.MethodPatch); b["url"] != hook+"2" || b["authHeader"] != nil {
		t.Fatalf("sent %v", b)
	}
	h.apply(dir, cfg(hook+"2", header+"  url_wo_version = 2\n  headers_wo_version = 1"))
	if _, b := h.lastRequest(http.MethodPatch); b["url"] != nil || b["authHeader"] == nil {
		t.Fatalf("sent %v", b)
	}
	// Another host needs no version, takes the header along, and says so.
	moved := cfg("https://siem2.example.com/x", header+"  url_wo_version = 2\n  headers_wo_version = 1")
	if out := h.apply(dir, moved); !strings.Contains(out, "The host changes") {
		t.Fatalf("no warning:\n%s", out)
	}
	h.planIsEmpty(dir)
	// Moved in the dashboard: in the plan, and moved back.
	h.mustCall(http.MethodPatch, h.path("export-destinations/siem"), map[string]any{"url": "https://other.example.com/", "authHeader": nil})
	if code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false"); code != 2 || !strings.Contains(out, "other.example.com") {
		t.Fatalf("drift (%d):\n%s", code, out)
	}
	h.apply(dir, moved)
	h.planIsEmpty(dir)
	// Changed after the plan: refused.
	code, out := h.plannedThenChanged(dir, cfg("https://siem2.example.com/x", "  url_wo_version = 2"), func() {
		h.mustCall(http.MethodPatch, h.path("export-destinations/siem"), map[string]any{"name": "By hand"})
	})
	refusedAsChanged(t, code, out)
	h.apply(dir, cfg("https://siem2.example.com/x", "  url_wo_version = 2"))
	h.planIsEmpty(dir)
	if d := h.destination(); d["authHeaderName"] != nil {
		t.Fatalf("the header stayed: %v", d)
	}
	h.apply(dir, "")
	if code, _ := h.call(http.MethodGet, h.path("export-destinations/siem"), nil); code != 404 {
		t.Fatalf("destroy left it (%d)", code)
	}
}

func TestEndToEndExportDestinationOTLP(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	h.ensureSite("tf-exported")
	cfg := func(rest string) string {
		return destinationConfig("  type = \"otlp\"\n  datasets = [\"access\", \"tools\"]\n" + rest)
	}
	two := "  headers = [{ name = \"x-api-key\", value_wo = \"k-s3cret\" }, { name = \"x-team\", value_wo = \"platform\" }]\n"
	h.apply(dir, cfg("  url_wo = \"https://otel.example.com\"\n  sites = [\"tf-exported\"]\n  tunnels = []\n"+two))
	h.planIsEmpty(dir)
	if d := h.destination(); d["protocol"] != "http" || d["encoding"] != "protobuf" || len(d["headerNames"].([]any)) != 2 || len(d["sites"].([]any)) != 1 {
		t.Fatalf("destination: %v", d)
	}
	h.importedAgain(dir, "authproxy_export_destination.x", h.org+"/siem")
	h.planIsEmpty(dir)
	h.apply(dir, cfg("  url_wo = \"https://otel.example.com\"\n  encoding = \"json\"\n"+two))
	h.planIsEmpty(dir)
	h.apply(dir, cfg("  url_wo = \"https://otel.example.com:4317\"\n  protocol = \"grpc\""))
	h.planIsEmpty(dir)
	if d := h.destination(); d["protocol"] != "grpc" || len(d["headerNames"].([]any)) != 0 || d["sites"] != nil {
		t.Fatalf("destination: %v", d)
	}
	dir = t.TempDir()
	for rest, want := range map[string]string{
		"  url_wo = \"https://a.example.com\"\n  protocol = \"grpc\"\n  encoding = \"json\"":                                             "json goes over http only",
		"  url_wo = \"http://a.example.com\"":                                                                                            "must be an https:// URL",
		"  url_wo = \"https://a.example.com\"\n  headers = [{ name = \"cookie\", value_wo = \"x\" }]":                                    "is set by AuthProxy itself",
		"  url_wo = \"https://a.example.com\"\n  headers = [{ name = \"x-a\", value_wo = \"x\" }, { name = \"X-A\", value_wo = \"x\" }]": "lists a name twice",
	} {
		writeConfig(t, dir, cfg(rest))
		if code, out := h.tf(dir, "plan", "-input=false"); code == 0 || !strings.Contains(oneLine(out), want) {
			t.Fatalf("%q: want %q (%d):\n%s", rest, want, code, out)
		}
	}
	writeConfig(t, dir, destinationConfig("  datasets = [\"audit\"]\n  url_wo = \"https://a.example.com\"\n  protocol = \"http\""))
	if code, out := h.tf(dir, "plan", "-input=false"); code == 0 || !strings.Contains(oneLine(out), `goes with type = "otlp"`) {
		t.Fatalf("(%d):\n%s", code, out)
	}
}

// ensureSite: a site the test needs and Terraform doesn't manage.
func (h *harness) ensureSite(slug string) {
	h.mustCall(http.MethodPost, h.path("sites"), map[string]any{"name": slug, "slug": slug, "backendUrl": "https://example.com"})
	if h.contract {
		h.after = append(h.after, func() { h.deleteCreated("sites/" + slug) })
	}
}

func connectionConfig(rest string) string {
	return "resource \"authproxy_connection_provider\" \"x\" {\n  name = \"Accounts\"\n  slug = \"accounts\"\n" + rest + "\n}\n"
}

func (h *harness) connectionProvider() map[string]any {
	return h.mustCall(http.MethodGet, h.path("connection-providers/accounts"), nil)["connectionProvider"].(map[string]any)
}

func TestEndToEndConnectionProviderTemplate(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	const address = "authproxy_connection_provider.x"
	// First without a client: the redirect URI to register is an output of it.
	h.apply(dir, connectionConfig("  template = \"github\"")+"output \"uri\" { value = authproxy_connection_provider.x.redirect_uri }\n")
	h.planIsEmpty(dir)
	if _, out := h.tf(dir, "output"); !strings.Contains(out, "/_auth/connect/callback/") {
		t.Fatalf("redirect URI:\n%s", out)
	}
	// Set by hand meanwhile, not in the configuration: left alone.
	h.mustCall(http.MethodPatch, h.path("connection-providers/accounts"), map[string]any{"clientId": "by-hand"})
	h.planIsEmpty(dir)
	with := "  template = \"github\"\n  client_id = \"Iv1.abc\"\n  client_secret_wo = \"client-s3cret\"\n"
	h.apply(dir, connectionConfig(with+"  allowed_hosts = [\"api.github.com\", \"uploads.github.com\"]\n  scopes = [\"repo\"]"))
	h.planIsEmpty(dir)
	p := h.connectionProvider()
	if p["secretConfigured"] != true || p["config"].(map[string]any)["clientId"] != "Iv1.abc" || len(p["config"].(map[string]any)["allowedHosts"].([]any)) != 3 {
		t.Fatalf("provider: %v", p)
	}
	if strings.Contains(readState(t, dir), "s3cret") {
		t.Fatal("the secret is in the state")
	}
	h.importedAgain(dir, address, h.org+"/accounts")
	if code, out := h.tf(dir, "plan", "-input=false"); code != 0 || strings.Contains(out, "must be replaced") {
		t.Fatalf("after an import (%d):\n%s", code, out)
	}
	h.apply(dir, connectionConfig(with+"  allowed_hosts = [\"uploads.github.com\"]\n  scopes = [\"repo\"]\n  description = \"Everyone's own\""))
	h.planIsEmpty(dir)
	if _, b := h.lastRequest(http.MethodPatch); b["clientSecret"] != nil || b["clientId"] != nil || b["description"] != "Everyone's own" {
		t.Fatalf("only what changed is sent: %v", b)
	}
	h.apply(dir, connectionConfig(with+"  allowed_hosts = [\"uploads.github.com\"]\n  scopes = [\"repo\"]\n  enabled = false\n  client_secret_wo_version = 2"))
	if _, b := h.lastRequest(http.MethodPatch); b["clientSecret"] != "client-s3cret" || b["enabled"] != false {
		t.Fatalf("a rotation: %v", b)
	}
	code, out := h.plannedThenChanged(dir, connectionConfig(with), func() {
		h.mustCall(http.MethodPatch, h.path("connection-providers/accounts"), map[string]any{"name": "By hand"})
	})
	refusedAsChanged(t, code, out)
	h.apply(dir, "")
	if code, _ := h.call(http.MethodGet, h.path("connection-providers/accounts"), nil); code != 404 {
		t.Fatalf("destroy left it (%d)", code)
	}
}

func customConnection(host, rest string) string {
	return connectionConfig("  authorization_endpoint = \"https://" + host + "/authorize\"\n  token_endpoint = \"https://" + host + "/token\"\n" +
		"  allowed_hosts = [\"api.example.com\"]\n  client_id = \"abc\"\n  client_secret_wo = \"client-s3cret\"\n" + rest)
}

func TestEndToEndConnectionProviderCustom(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	full := `  revocation_endpoint    = "https://auth.example.com/revoke"
  issuer                 = "https://auth.example.com"
  client_auth            = "client_secret_post"
  scopes                 = ["read"]
  extra_authorize_params = { audience = "https://api.example.com" }
  account                = { endpoint = "https://api.example.com/me", id_path = "data.id", label_path = "data.name" }
`
	h.apply(dir, customConnection("auth.example.com", full))
	h.planIsEmpty(dir)
	h.importedAgain(dir, "authproxy_connection_provider.x", h.org+"/accounts")
	h.planIsEmpty(dir)
	// Another endpoint: AuthProxy forgets the secret, so it goes with the change, and the plan says so.
	if out := h.apply(dir, customConnection("auth2.example.com", full)); !strings.Contains(out, "client_secret_wo is sent with the new endpoint") {
		t.Fatalf("no warning:\n%s", out)
	}
	h.planIsEmpty(dir)
	if h.connectionProvider()["secretConfigured"] != true {
		t.Fatal("the secret is gone")
	}
	h.apply(dir, customConnection("auth2.example.com", ""))
	h.planIsEmpty(dir)
	c := h.connectionProvider()["config"].(map[string]any)
	if c["issuer"] != nil || c["account"] != nil || len(c["extraAuthorizeParams"].(map[string]any)) != 0 || c["clientAuth"] != "client_secret_basic" ||
		c["revocation"].(map[string]any)["style"] != "none" {
		t.Fatalf("removed attributes stayed: %v", c)
	}
	// Without the secret in the configuration, the plan says AuthProxy will have none.
	bare := strings.Replace(customConnection("auth3.example.com", ""), "  client_secret_wo = \"client-s3cret\"\n", "", 1)
	if out := h.apply(dir, bare); !strings.Contains(out, "AuthProxy forgets the client secret") {
		t.Fatalf("no warning:\n%s", out)
	}
	h.planIsEmpty(dir)

	h.apply(dir, "")
	h.apply(dir, connectionConfig("  template = \"microsoft\""))
	h.planIsEmpty(dir)
	h.apply(dir, connectionConfig("  template = \"microsoft\"\n  tenant = \"acme.example.com\""))
	h.planIsEmpty(dir)
	dir = t.TempDir()
	for rest, want := range map[string]string{
		"": "is required without a template",
		"  template = \"github\"\n  issuer = \"https://x.example.com\"": "is set by the template",
		"  template = \"github\"\n  tenant = \"common\"":                "goes with template",
		"  template = \"github\"\n  allowed_hosts = [\"https://x\"]":    "without a scheme, port or path",
	} {
		writeConfig(t, dir, connectionConfig(rest))
		if code, out := h.tf(dir, "plan", "-input=false"); code == 0 || !strings.Contains(oneLine(out), want) {
			t.Fatalf("%q: want %q (%d):\n%s", rest, want, code, out)
		}
	}
}

// Values known only during the apply, and a module's empty defaults.
func TestEndToEndConnectionsWithUnknownAndEmptyValues(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	y := func(v string) string { return "resource \"terraform_data\" \"y\" {\n  input = \"" + v + "\"\n}\n" }
	custom := func(host, rest string) string {
		return strings.ReplaceAll(strings.Replace(customConnection("HOST", rest), "  client_secret_wo = \"client-s3cret\"\n", "", 1), "HOST", host)
	}
	dest := func(url, rest string) string {
		return destinationConfig("  datasets = [\"audit\"]\n  url_wo = " + url + "\n" + rest)
	}
	h.apply(dir, y("a")+custom("auth.example.com", "  extra_authorize_params = {}")+dest(`"https://siem.example.com/x"`, ""))
	h.planIsEmpty(dir)
	h.importedAgain(dir, "authproxy_connection_provider.x", h.org+"/accounts")
	h.apply(dir, y("a")+custom("auth.example.com", "  extra_authorize_params = {}")+dest(`"https://siem.example.com/x"`, ""))
	h.planIsEmpty(dir)
	// The endpoint turns out the same, the destination's host another one.
	h.mustCall(http.MethodPatch, h.path("connection-providers/accounts"), map[string]any{"clientSecret": "by-hand"})
	unknown := y("b") + custom(`${terraform_data.y.output == \"never\" ? \"x\" : \"auth\"}.example.com`, "  description = \"d\"") +
		dest(`"https://${terraform_data.y.output}.example.com/x"`, "  gzip = true")
	unknown = strings.ReplaceAll(unknown, `\"`, `"`)
	h.apply(dir, unknown)
	h.planIsEmpty(dir)
	if d := h.destination(); d["host"] != "b.example.com" || h.connectionProvider()["secretConfigured"] != true {
		t.Fatalf("destination: %v", d)
	}
	writeConfig(t, dir, dest(`"https://bücher.example.com/"`, ""))
	if code, out := h.tf(dir, "plan", "-input=false"); code == 0 || !strings.Contains(oneLine(out), "in ASCII") {
		t.Fatalf("(%d):\n%s", code, out)
	}
	writeConfig(t, dir, strings.Replace(customConnection("auth.example.com", "  client_auth = \"none\""), "HOST", "", 1))
	if code, out := h.tf(dir, "plan", "-input=false"); code == 0 || !strings.Contains(oneLine(out), "a client without a secret") {
		t.Fatalf("(%d):\n%s", code, out)
	}
	writeConfig(t, dir, identityBlock("  name = \"x\"\n  preset = \"azure-managed-identity\"\n  audience = \"API://X\""))
	if code, out := h.tf(dir, "plan", "-input=false"); code == 0 || !strings.Contains(oneLine(out), "must be in lower case with this preset") {
		t.Fatalf("(%d):\n%s", code, out)
	}
	h.apply(dir, "")
}

// People are connected: AuthProxy refuses a change that disconnects them until the configuration accepts it.
func TestEndToEndConnectionProviderDisconnectsOnlyWhenTold(t *testing.T) {
	h := newHarness(t)
	h.skipInContract("a person's connection needs a real sign-in at a third party")
	dir := t.TempDir()
	h.apply(dir, customConnection("auth.example.com", "  scopes = [\"read\"]"))
	h.api.connected["accounts"] = true
	wider := "  scopes = [\"read\", \"write\"]"
	writeConfig(t, dir, customConnection("auth.example.com", wider))
	if code, out := h.tf(dir, "apply", "-auto-approve", "-input=false"); code == 0 || !strings.Contains(oneLine(out), "set confirm_invalidate = true") {
		t.Fatalf("(%d):\n%s", code, out)
	}
	if out := h.apply(dir, customConnection("auth.example.com", wider+"\n  confirm_invalidate = true")); !strings.Contains(out, "may have to connect again") {
		t.Fatalf("no warning:\n%s", out)
	}
	h.planIsEmpty(dir)
	from := h.count(http.MethodPatch)
	h.apply(dir, customConnection("auth.example.com", wider))
	h.planIsEmpty(dir)
	if h.count(http.MethodPatch) != from {
		t.Fatal("removing confirm_invalidate wrote something")
	}
	h.api.inUse["accounts"] = true
	writeConfig(t, dir, "")
	if code, out := h.tf(dir, "apply", "-auto-approve", "-input=false"); code == 0 || !strings.Contains(out, "used by wiki") {
		t.Fatalf("(%d):\n%s", code, out)
	}
	h.api.inUse["accounts"] = false
}

func TestEndToEndDataSourceExportDestination(t *testing.T) {
	runDataSourceCase(t, newHarness(t), dataSourceCase{typ: "export_destination", slug: "tf-ds-siem", resource: `
resource "authproxy_export_destination" "r" {
  slug     = "tf-ds-siem"
  name     = "SIEM"
  url_wo   = "https://siem.example.com/ds-s3cret"
  datasets = ["audit"]
  headers  = [{ name = "Authorization", value_wo = "ds-header-s3cret" }]
}
`, absent: []string{"url_wo", "url_wo_version", "headers_wo_version"}, secrets: []string{"ds-s3cret", "ds-header-s3cret"}})
}

func TestEndToEndDataSourceConnectionProvider(t *testing.T) {
	runDataSourceCase(t, newHarness(t), dataSourceCase{typ: "connection_provider", slug: "tf-ds-github", resource: `
resource "authproxy_connection_provider" "r" {
  slug             = "tf-ds-github"
  name             = "GitHub"
  template         = "github"
  client_id        = "Iv1.abc"
  client_secret_wo = "ds-s3cret"
}
`, absent: []string{"client_secret_wo", "client_secret_wo_version", "confirm_invalidate"}, secrets: []string{"ds-s3cret"}})
}

// Deleted in the dashboard: made again, on Terraform 1.11 too (CI runs the tests named Outside there).
func TestEndToEndConnectionsDeletedOutside(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	h.apply(dir, connectionConfig("  template = \"github\"")+destinationConfig("  datasets = [\"audit\"]\n  url_wo = \"https://siem.example.com/x\"")+identityBlock(presetIdentity))
	h.deleteOutside("connection-providers", "accounts")
	h.deleteOutside("export-destinations", "siem")
	h.mustCall(http.MethodPost, h.path("service-accounts/ci/federated-identities/revoke"), map[string]any{"id": h.identities()[0].(map[string]any)["id"]})
	if code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false"); code != 2 || !strings.Contains(out, "Plan: 3 to add, 0 to change, 0 to destroy") {
		t.Fatalf("(%d):\n%s", code, out)
	}
}
