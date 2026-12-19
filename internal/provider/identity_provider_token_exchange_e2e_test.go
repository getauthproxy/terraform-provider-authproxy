package provider

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func teBlock(body string) string {
	return "\n  token_exchange = {\n" + body + "\n  }"
}

const teSeparateClient = `    retain_user_tokens = true
    token_endpoint     = "https://acme.okta.com/oauth2/v1/token"
    client_id          = "0oa-exchange"
    client_auth        = "client_secret_post"`

func teWithSecret(secret string, version int) string {
	return teSeparateClient + "\n    exchange_client_secret_wo = \"" + secret + "\"\n    exchange_client_secret_wo_version = " + itoa(version)
}

func flat(out string) string { return strings.Join(strings.Fields(out), " ") }

// Without the block, token exchange is never sent and the server's settings never show as drift.
func TestEndToEndIdentityProviderTokenExchangeAbsentIsNeverSent(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	h.apply(dir, idpConfig("", "s3cret", 0))
	if _, b := h.lastRequest("POST"); b["tokenExchange"] != nil {
		t.Fatalf("create sent tokenExchange: %v", b)
	}
	h.mustCall("PATCH", h.path("identity-providers/okta"), map[string]any{"tokenExchange": map[string]any{"retainUserTokens": true}})
	if code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false"); code != 0 {
		t.Fatalf("token exchange set outside is not managed: no changes expected (%d):\n%s", code, out)
	}
	h.apply(dir, idpConfig("\n  use_userinfo = true", "s3cret", 0))
	if patch, b := h.lastRequest("PATCH"); b["useUserinfo"] != true || b["tokenExchange"] != nil {
		t.Fatalf("update: %s", patch)
	}
	got := h.mustCall("GET", h.path("identity-providers/okta"), nil)["identityProvider"].(map[string]any)
	if te, _ := got["tokenExchange"].(map[string]any); te == nil || te["retainUserTokens"] != true {
		t.Fatalf("the settings made outside must stay: %v", got["tokenExchange"])
	}
}

func TestEndToEndIdentityProviderTokenExchangeLifecycle(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	cfg := func(extra, secret string, version int, issuer string) string {
		c := idpConfig(extra+teBlock(strings.ReplaceAll(teWithSecret("xs-"+secret, version), "https://acme.okta.com", issuer)), "s3cret", 1)
		return strings.Replace(c, `issuer           = "https://acme.okta.com"`, `issuer           = "`+issuer+`"`, 1)
	}
	h.apply(dir, cfg("", "one", 1, "https://acme.okta.com"))
	_, b := h.lastRequest("POST")
	te, _ := b["tokenExchange"].(map[string]any)
	if te == nil || te["retainUserTokens"] != true || te["clientId"] != "0oa-exchange" || te["clientAuth"] != "client_secret_post" ||
		te["tokenEndpoint"] != "https://acme.okta.com/oauth2/v1/token" || te["exchangeClientSecret"] != "xs-one" {
		t.Fatalf("create: %v", b)
	}
	if code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false"); code != 0 {
		t.Fatalf("no changes expected (%d):\n%s", code, out)
	}

	// An ordinary change sends the whole block, without the secret.
	h.apply(dir, cfg("\n  use_userinfo = true", "one", 1, "https://acme.okta.com"))
	if _, b := h.lastRequest("PATCH"); b["tokenExchange"] == nil || b["tokenExchange"].(map[string]any)["exchangeClientSecret"] != nil ||
		b["tokenExchange"].(map[string]any)["clientId"] != "0oa-exchange" {
		t.Fatalf("update: %v", b)
	}
	// A rotation sends it once.
	h.apply(dir, cfg("", "two", 2, "https://acme.okta.com"))
	// A new issuer sends both secrets (AuthProxy refuses a moved issuer without them).
	h.apply(dir, cfg("", "two", 2, "https://login.acme.com"))
	if _, b := h.lastRequest("PATCH"); b["clientSecret"] != "s3cret" || b["tokenExchange"].(map[string]any)["exchangeClientSecret"] != "xs-two" {
		t.Fatalf("issuer change: %v", b)
	}
	if got := strings.Join(h.exchangeSecretsSent(), ","); got != "xs-one,xs-two,xs-two" {
		t.Fatalf("exchange secrets sent: %s", got)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "terraform.tfstate"))
	if len(raw) == 0 || strings.Contains(string(raw), "xs-") || strings.Contains(string(raw), "s3cret") {
		t.Fatalf("a secret reached the state:\n%s", raw)
	}

	// Drift inside a managed block shows.
	h.mustCall("PATCH", h.path("identity-providers/okta"), map[string]any{"tokenExchange": map[string]any{"retainUserTokens": false,
		"tokenEndpoint": "https://login.acme.com/oauth2/v1/token", "clientId": "0oa-exchange", "clientAuth": "client_secret_post"}})
	if code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false"); code != 2 || !strings.Contains(flat(out), "retain_user_tokens = false -> true") {
		t.Fatalf("drift (%d):\n%s", code, out)
	}
	h.apply(dir, cfg("", "two", 2, "https://login.acme.com"))

	// Removing the block stops managing it: a warning, nothing sent, AuthProxy keeps the settings.
	plain := strings.Replace(idpConfig("", "s3cret", 1), `issuer           = "https://acme.okta.com"`, `issuer           = "https://login.acme.com"`, 1)
	writeConfig(t, dir, plain)
	if code, out := h.tf(dir, "plan", "-input=false"); code != 0 || !strings.Contains(flat(out), "Token exchange no longer managed") {
		t.Fatalf("want the warning (%d):\n%s", code, out)
	}
	h.apply(dir, plain)
	if _, b := h.lastRequest("PATCH"); b != nil && b["tokenExchange"] != nil {
		t.Fatalf("a removed block must not be sent: %v", b)
	}
	got := h.mustCall("GET", h.path("identity-providers/okta"), nil)["identityProvider"].(map[string]any)
	if te, _ := got["tokenExchange"].(map[string]any); te == nil || te["clientId"] != "0oa-exchange" || te["retainUserTokens"] != true {
		t.Fatalf("AuthProxy keeps the settings: %v", got["tokenExchange"])
	}
	if code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false"); code != 0 {
		t.Fatalf("no changes expected once unmanaged (%d):\n%s", code, out)
	}
}

// Turning retain_user_tokens off while something exchanges the users' tokens: AuthProxy's 409 is shown.
func TestEndToEndIdentityProviderTokenExchangeRetainOffInUse(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	h.apply(dir, idpConfig(teBlock("    retain_user_tokens = true"), "s3cret", 0))
	h.setExchangeUser("okta", true)
	writeConfig(t, dir, idpConfig(teBlock("    retain_user_tokens = false"), "s3cret", 0))
	code, out := h.tf(dir, "apply", "-auto-approve", "-input=false")
	if code == 0 || !strings.Contains(flat(out), "Can't stop keeping users' tokens") {
		t.Fatalf("want the in_use refusal (%d):\n%s", code, out)
	}
	h.setExchangeUser("okta", false)
	h.apply(dir, idpConfig(teBlock("    retain_user_tokens = false"), "s3cret", 0))
	if code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false"); code != 0 {
		t.Fatalf("no changes expected (%d):\n%s", code, out)
	}
}

func TestEndToEndIdentityProviderTokenExchangePlanChecks(t *testing.T) {
	h := newHarness(t)
	for _, c := range []struct{ block, msg string }{
		{`    token_endpoint = "https://evil.example/token"`, "must be on the issuer's origin"},
		{`    token_endpoint = "http://acme.okta.com/token"`, "https:// URL"},
		{`    exchange_client_secret_wo = "xs"`, "set client_id"},
		{`    client_id = "0oa-exchange"`, "needs its secret"},
		{`    client_auth = "private_key_jwt"`, "client_secret_basic, client_secret_post"},
	} {
		dir := t.TempDir()
		writeConfig(t, dir, idpConfig(teBlock(c.block), "s", 0))
		code, out := h.tf(dir, "plan", "-input=false")
		if code == 0 || !strings.Contains(flat(out), c.msg) {
			t.Fatalf("%s: want a plan error mentioning %q (%d):\n%s", c.block, c.msg, code, out)
		}
	}
	if h.count("POST") != 0 {
		t.Fatal("nothing must be sent")
	}
	// A new client needs its secret again.
	dir := t.TempDir()
	h.apply(dir, idpConfig(teBlock(teWithSecret("xs", 1)), "s3cret", 0))
	writeConfig(t, dir, idpConfig(teBlock(strings.Replace(teSeparateClient, "0oa-exchange", "0oa-other", 1)+"\n    exchange_client_secret_wo_version = 1"), "s3cret", 0))
	if code, out := h.tf(dir, "plan", "-input=false"); code == 0 || !strings.Contains(flat(out), "needs its secret") {
		t.Fatalf("a new client_id without its secret (%d):\n%s", code, out)
	}
	// The same client without the secret in the configuration: AuthProxy keeps the stored one.
	writeConfig(t, dir, idpConfig(teBlock(teSeparateClient+"\n    exchange_client_secret_wo_version = 1"), "s3cret", 0))
	if code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false"); code != 0 {
		t.Fatalf("no changes expected (%d):\n%s", code, out)
	}
}

// Token exchange set outside Terraform, then a block added to the configuration: the plan says what the block would
// replace (state had no block, so the diff alone shows only additions).
func TestEndToEndIdentityProviderTokenExchangeTakeOverWarns(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	h.apply(dir, idpConfig("", "s3cret", 0))
	h.mustCall("PATCH", h.path("identity-providers/okta"), map[string]any{"tokenExchange": map[string]any{"retainUserTokens": true,
		"tokenEndpoint": "https://acme.okta.com/oauth2/v1/token", "clientId": "0oa-dashboard", "exchangeClientSecret": "xs-dashboard"}})
	h.tf(dir, "refresh", "-input=false") // the server's settings, kept in private state
	writeConfig(t, dir, idpConfig(teBlock("    retain_user_tokens = false"), "s3cret", 0))
	code, out := h.tf(dir, "plan", "-input=false")
	f := flat(out)
	for _, want := range []string{"This block replaces token exchange set outside Terraform", "retain_user_tokens true -> false",
		"deletes every stored user IdP token", `token_endpoint "https://acme.okta.com/oauth2/v1/token" is cleared`,
		`separate exchange client "0oa-dashboard" and its stored secret are dropped`} {
		if code != 0 || !strings.Contains(f, want) {
			t.Fatalf("want %q (%d):\n%s", want, code, out)
		}
	}
	// A block that copies the current values plans no warning.
	writeConfig(t, dir, idpConfig(teBlock(`    retain_user_tokens = true
    token_endpoint     = "https://acme.okta.com/oauth2/v1/token"
    client_id          = "0oa-dashboard"
    exchange_client_secret_wo = "xs-dashboard"`), "s3cret", 0))
	if _, out := h.tf(dir, "plan", "-input=false"); strings.Contains(out, "replaces token exchange") {
		t.Fatalf("no warning when the block keeps the values:\n%s", out)
	}
}

// An import takes token exchange from AuthProxy: a block plans a real diff against it, no block plans its removal.
func TestEndToEndIdentityProviderTokenExchangeImportReadsIt(t *testing.T) {
	h := newHarness(t)
	h.mustCall("POST", h.path("identity-providers"), map[string]any{"slug": "okta", "name": "Okta", "issuer": "https://acme.okta.com",
		"clientId": "0oa123", "clientSecret": "s3cret", "tokenExchange": map[string]any{"retainUserTokens": true,
			"tokenEndpoint": "https://acme.okta.com/oauth2/v1/token", "clientId": "0oa-dashboard", "exchangeClientSecret": "xs-dashboard"}})
	dir := t.TempDir()
	writeConfig(t, dir, idpConfig(teBlock("    retain_user_tokens = false"), "s3cret", 0))
	if code, out := h.tf(dir, "import", "-input=false", "authproxy_identity_provider.okta", h.org+"/okta"); code != 0 {
		t.Fatalf("import (%d):\n%s", code, out)
	}
	code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false")
	f := flat(out)
	if code != 2 || !strings.Contains(f, "retain_user_tokens = true -> false") || !strings.Contains(f, `- client_id = "0oa-dashboard"`) ||
		!strings.Contains(f, `- token_endpoint = "https://acme.okta.com/oauth2/v1/token"`) {
		t.Fatalf("want a diff against the imported settings (%d):\n%s", code, out)
	}
	// Without the block: the plan stops managing it, with the warning, and nothing is reset.
	writeConfig(t, dir, idpConfig("", "s3cret", 0))
	if code, out := h.tf(dir, "plan", "-input=false"); code != 0 || !strings.Contains(flat(out), "Token exchange no longer managed") {
		t.Fatalf("want the removal warning (%d):\n%s", code, out)
	}
}
