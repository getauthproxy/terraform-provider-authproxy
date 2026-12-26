package provider

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

func idpConfig(extra string, secret string, version int) string {
	v := ""
	if version > 0 {
		v = "\n  client_secret_wo_version = " + itoa(version)
	}
	return `
resource "authproxy_identity_provider" "okta" {
  slug             = "okta"
  name             = "Okta"
  issuer           = "https://acme.okta.com"
  client_id        = "0oa123"
  client_secret_wo = "` + secret + `"` + v + extra + `
}
`
}

func itoa(n int) string { return strconv.Itoa(n) }

func TestEndToEndIdentityProviderWriteOnlySecret(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()

	h.apply(dir, idpConfig("", "s3cret-one", 1))
	post, body := h.lastRequest("POST")
	if !strings.HasPrefix(post, "POST "+h.path("identity-providers?")) || body["clientSecret"] != "s3cret-one" ||
		body["scopes"] != "openid email profile" || body["emailClaim"] != "email" {
		t.Fatalf("create: %s", post)
	}
	if h.count("PATCH") != 0 {
		t.Fatal("no settings beyond the create's: no PATCH")
	}
	// The secret is in no file Terraform keeps, nor in what it prints.
	raw, _ := os.ReadFile(filepath.Join(dir, "terraform.tfstate"))
	if len(raw) == 0 || strings.Contains(string(raw), "s3cret") {
		t.Fatalf("the secret reached the state (or no state):\n%s", raw)
	}
	_, out := h.tf(dir, "state", "show", "authproxy_identity_provider.okta")
	flat := strings.Join(strings.Fields(out), " ")
	if strings.Contains(out, "s3cret") || !strings.Contains(flat, `display_name = "Okta"`) ||
		!strings.Contains(flat, "client_secret_wo = (write-only attribute)") ||
		!strings.Contains(flat, `redirect_uri = "https://authproxy.app/_auth/callback/oidc/`+stateValue(out, "identity_provider_id")+`"`) {
		t.Fatalf("state show:\n%s", out)
	}
	if code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false"); code != 0 {
		t.Fatalf("no changes expected (%d):\n%s", code, out)
	}

	// Another secret without a new version: Terraform can't see it, nothing is sent.
	writeConfig(t, dir, idpConfig("", "s3cret-other", 1))
	if code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false"); code != 0 {
		t.Fatalf("a write-only change alone plans nothing (%d):\n%s", code, out)
	}

	// An ordinary change: every managed field, and no secret.
	h.apply(dir, idpConfig("\n  scopes = \"openid email profile groups\"\n  use_userinfo = true", "s3cret-one", 1))
	patch, b := h.lastRequest("PATCH")
	if _, sent := b["clientSecret"]; sent || b["scopes"] != "openid email profile groups" || b["useUserinfo"] != true ||
		b["idJag"] != false || b["description"] != "" {
		t.Fatalf("update: %s", patch)
	}

	// A rotation: the version changes, the secret goes out once.
	h.apply(dir, idpConfig("", "s3cret-two", 2))
	if _, b := h.lastRequest("PATCH"); b["clientSecret"] != "s3cret-two" || b["scopes"] != "openid email profile" || b["useUserinfo"] != false {
		t.Fatalf("rotation / defaults: %v", b)
	}
	if strings.Join(h.secretsSent(), ",") != "s3cret-one,s3cret-two" {
		t.Fatalf("secrets sent: %v", h.secretsSent())
	}
	raw, _ = os.ReadFile(filepath.Join(dir, "terraform.tfstate"))
	if strings.Contains(string(raw), "s3cret") {
		t.Fatal("the rotated secret reached the state")
	}

	// Drift on the issuer shows.
	h.mustCall("PATCH", h.path("identity-providers/okta"), map[string]any{"issuer": "https://evil.example", "clientSecret": "s3cret-outside"})
	if code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false"); code != 2 || !strings.Contains(out, `"https://evil.example" -> "https://acme.okta.com"`) {
		t.Fatalf("drift (%d):\n%s", code, out)
	}
	h.apply(dir, idpConfig("", "s3cret-two", 2))

	// Import elsewhere: nothing to change, and no secret sent.
	other := t.TempDir()
	writeConfig(t, other, idpConfig("", "s3cret-two", 2))
	if code, out := h.tf(other, "import", "-input=false", "authproxy_identity_provider.okta", h.org+"/okta"); code != 0 {
		t.Fatalf("import (%d):\n%s", code, out)
	}
	if code, out := h.tf(other, "plan", "-detailed-exitcode", "-input=false"); code != 2 || !strings.Contains(out, "client_secret_wo_version") {
		// The imported state has no version: setting it is the only change, and it sends the secret once.
		t.Fatalf("after import, only the version differs (%d):\n%s", code, out)
	}

	// Still attached: the delete's 409 is shown, the provider stays.
	h.setInUse("identity-providers", "identityProvider", "okta", true)
	code, out := h.tf(dir, "destroy", "-auto-approve", "-input=false")
	if code == 0 || !strings.Contains(strings.Join(strings.Fields(out), " "), "in_use") {
		t.Fatalf("want the in_use error (%d):\n%s", code, out)
	}
	h.setInUse("identity-providers", "identityProvider", "okta", false)
	if code, out := h.tf(dir, "destroy", "-auto-approve", "-input=false"); code != 0 {
		t.Fatalf("destroy (%d):\n%s", code, out)
	}
	if del, _ := h.lastRequest("DELETE"); !strings.HasPrefix(del, "DELETE "+h.path("identity-providers/okta?confirm=okta")) {
		t.Fatalf("delete: %s", del)
	}
}

func TestEndToEndIdentityProviderSettingsTheCreateDoesNotTake(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	h.apply(dir, idpConfig("\n  backchannel_logout = true\n  display_name = \"Acme SSO\"", "s3cret", 0))
	patch, b := h.lastRequest("PATCH")
	if b["backchannelLogout"] != true || b["clientSecret"] != nil {
		t.Fatalf("the follow-up update: %s", patch)
	}
	if _, b := h.lastRequest("POST"); b["displayName"] != "Acme SSO" {
		t.Fatalf("create: %v", b)
	}
	if code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false"); code != 0 {
		t.Fatalf("no changes expected (%d):\n%s", code, out)
	}
}

func TestEndToEndIdentityProviderPlanChecks(t *testing.T) {
	h := newHarness(t)
	for _, c := range []struct{ cfg, msg string }{
		{strings.Replace(idpConfig("", "s", 0), `slug             = "okta"`, `slug             = "google"`, 1), "reserved for a built-in"},
		{strings.Replace(idpConfig("", "s", 0), `"https://acme.okta.com"`, `"http://acme.okta.com"`, 1), "https://"},
		{idpConfig("\n  scopes = \"email profile\"", "s", 0), `include "openid"`},
		{idpConfig("\n  email_claim = \"e mail\"", "s", 0), "letters, digits"},
		{idpConfig("\n  redirect = \"both\"", "s", 0), "per_idp, shared"},
		{strings.Replace(idpConfig("", "s", 0), `"https://acme.okta.com"`, `"https://acme.auth0.com/"`, 1), "must not end with a slash"},
		{strings.Replace(idpConfig("", "s", 0), `"https://acme.okta.com"`, `"https://acme.okta.com?x=1"`, 1), "query string"},
		{idpConfig("\n  groups_claim = []", "s", 0), "at least 1"},
		{idpConfig("\n  id_jag_issuer = \"https://acme.okta.com/oauth2\"", "s", 0), "origin with no path"},
	} {
		dir := t.TempDir()
		writeConfig(t, dir, c.cfg)
		code, out := h.tf(dir, "plan", "-input=false")
		if code == 0 || !strings.Contains(strings.Join(strings.Fields(out), " "), c.msg) {
			t.Fatalf("want a plan error mentioning %q (%d):\n%s", c.msg, code, out)
		}
	}
	if h.count("POST") != 0 {
		t.Fatal("nothing must be sent")
	}
}

func TestEndToEndIdentityProviderInAHiddenOrganizationIsAnError(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	h.apply(dir, idpConfig("", "s3cret", 0))
	h.hideOrg(true)
	code, out := h.tf(dir, "plan", "-input=false")
	if code == 0 || !strings.Contains(strings.Join(strings.Fields(out), " "), `can't find the organization "`+h.org+`"`) || strings.Contains(out, "will be created") {
		t.Fatalf("want an error, not a re-create (%d):\n%s", code, out)
	}
}

func TestEndToEndIdentityProviderIssuerChangeSendsTheSecret(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	h.apply(dir, idpConfig("", "s3cret", 1))
	// A new issuer with the same secret version: AuthProxy needs the secret again, the provider sends it.
	h.apply(dir, strings.Replace(idpConfig("", "s3cret", 1), "https://acme.okta.com", "https://login.acme.com", 1))
	if _, b := h.lastRequest("PATCH"); b["clientSecret"] != "s3cret" || b["issuer"] != "https://login.acme.com" {
		t.Fatalf("issuer change: %v", b)
	}
	if code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false"); code != 0 {
		t.Fatalf("no changes expected (%d):\n%s", code, out)
	}
}

func TestEndToEndIdentityProviderRedirectSwitchUpdatesTheURI(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	h.apply(dir, idpConfig("", "s3cret", 0))
	h.apply(dir, idpConfig("\n  redirect = \"shared\"", "s3cret", 0))
	_, out := h.tf(dir, "state", "show", "authproxy_identity_provider.okta")
	if !strings.Contains(strings.Join(strings.Fields(out), " "), `redirect_uri = "https://authproxy.app/_auth/callback/oidc"`) {
		t.Fatalf("redirect_uri after the switch:\n%s", out)
	}
	if code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false"); code != 0 {
		t.Fatalf("no changes expected (%d):\n%s", code, out)
	}
}

func TestEndToEndIdentityProviderImportRefusesBuiltIns(t *testing.T) {
	h := newHarness(t)
	for _, block := range []string{
		`import {
  to = authproxy_identity_provider.okta
  id = "` + h.org + `/google"
}`,
		`import {
  to       = authproxy_identity_provider.okta
  identity = { organization = "` + h.org + `", slug = "github" }
}`,
	} {
		if strings.Contains(block, "identity =") && !h.importsByIdentity() {
			continue
		}
		dir := t.TempDir()
		writeConfig(t, dir, strings.Replace(idpConfig("", "s", 0), `slug             = "okta"`, ``, 1)+block)
		code, out := h.tf(dir, "plan", "-input=false")
		if code == 0 || !strings.Contains(out, "Built-in provider") {
			t.Fatalf("want the built-in refusal (%d):\n%s", code, out)
		}
	}
}

// stateValue reads one string attribute from `terraform state show` output.
func stateValue(out, key string) string {
	m := regexp.MustCompile(`(?m)^\s*` + regexp.QuoteMeta(key) + `\s*=\s*"([^"]*)"`).FindStringSubmatch(out)
	if m == nil {
		return "<no " + key + ">"
	}
	return m[1]
}

// The create copies a name of up to 100 characters into displayName, while the update takes 60 at most: an update of a
// provider with a long name and no display_name must not send the copied label back.
func TestEndToEndIdentityProviderLongNameWithoutDisplayNameUpdates(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	long := strings.Repeat("Acme corporate single sign-on ", 3)[:89] // 89 characters, over the update's 60
	cfg := func(extra string) string {
		return strings.Replace(idpConfig(extra, "s3cret", 0), `name             = "Okta"`, `name             = "`+long+`"`, 1)
	}
	h.apply(dir, cfg(""))
	h.apply(dir, cfg("\n  use_userinfo = true"))
	if _, b := h.lastRequest("PATCH"); b["useUserinfo"] != true {
		t.Fatalf("update: %v", b)
	} else if _, sent := b["displayName"]; sent {
		t.Fatalf("displayName sent though the configuration doesn't set it: %v", b)
	}
	if code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false"); code != 0 {
		t.Fatalf("no changes expected (%d):\n%s", code, out)
	}
	// Set in the configuration, it is sent.
	h.apply(dir, cfg("\n  use_userinfo = true\n  display_name = \"Acme SSO\""))
	if _, b := h.lastRequest("PATCH"); b["displayName"] != "Acme SSO" {
		t.Fatalf("display_name set: %v", b)
	}
}

// Settings the create doesn't take, refused by the follow-up update: the new provider is deleted and nothing goes to
// state, so the next apply doesn't replace a tainted provider (with a new redirect_uri) again and again.
func TestEndToEndIdentityProviderRefusedFollowUpUpdateLeavesNothing(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	writeConfig(t, dir, idpConfig("\n  id_jag = true\n  id_jag_issuer = \"https://other.example\"", "s3cret", 0))
	code, out := h.tf(dir, "apply", "-auto-approve", "-input=false")
	if flat := strings.Join(strings.Fields(out), " "); code == 0 || !strings.Contains(flat, "login issuer's origin") || !strings.Contains(flat, "created, then deleted") {
		t.Fatalf("want the refusal (%d):\n%s", code, out)
	}
	if del, _ := h.lastRequest("DELETE"); !strings.HasPrefix(del, "DELETE "+h.path("identity-providers/okta?confirm=okta")) {
		t.Fatalf("the new provider must be deleted: %q", del)
	}
	if status, _ := h.call("GET", h.path("identity-providers/okta"), nil); status != 404 {
		t.Fatalf("an identity provider was left behind (%d)", status)
	}
	if _, out := h.tf(dir, "state", "list"); strings.Contains(out, "authproxy_identity_provider.okta") {
		t.Fatalf("nothing must be in state:\n%s", out)
	}
}

func TestEndToEndIdentityProviderIssuerChangeWarns(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	h.apply(dir, idpConfig("", "s3cret", 1))
	writeConfig(t, dir, strings.Replace(idpConfig("", "s3cret", 1), "https://acme.okta.com", "https://login.acme.com", 1))
	code, out := h.tf(dir, "plan", "-input=false")
	if flat := strings.Join(strings.Fields(out), " "); code != 0 || !strings.Contains(flat, "The issuer changes: client_secret_wo is sent with it") {
		t.Fatalf("want the warning (%d):\n%s", code, out)
	}
	// With a new version too, the rotation is explicit: no warning.
	writeConfig(t, dir, strings.Replace(idpConfig("", "s3cret", 2), "https://acme.okta.com", "https://login.acme.com", 1))
	if _, out := h.tf(dir, "plan", "-input=false"); strings.Contains(out, "The issuer changes") {
		t.Fatalf("no warning with a version bump:\n%s", out)
	}
}

func TestEndToEndIdentityProviderDeletedOutsideIsCreatedAgain(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	h.apply(dir, idpConfig("\n  description = \"Staff\"", "s3cret", 0))
	h.deleteOutside("identity-providers", "okta")
	code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false")
	if code != 2 || !strings.Contains(out, "will be created") {
		t.Fatalf("want a create (%d):\n%s", code, out)
	}
	h.apply(dir, idpConfig("\n  description = \"Staff\"", "s3cret", 0))
	if _, b := h.lastRequest("POST"); b["clientSecret"] != "s3cret" {
		t.Fatalf("the re-create sends the secret: %v", b)
	}
	// Removing the description clears it.
	h.apply(dir, idpConfig("", "s3cret", 0))
	if _, b := h.lastRequest("PATCH"); b["description"] != "" {
		t.Fatalf("description cleared: %v", b)
	}
	if raw, _ := os.ReadFile(filepath.Join(dir, "terraform.tfstate")); !strings.Contains(string(raw), `"description": "",`) {
		t.Fatalf("state:\n%s", raw)
	}
	if code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false"); code != 0 {
		t.Fatalf("no changes expected (%d):\n%s", code, out)
	}
}

// A groups_claim element known only at apply: the plan passes the element count, the apply sends the value.
func TestEndToEndIdentityProviderGroupsClaimFromAnotherResource(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	cfg := idpConfig("\n  groups_claim = [terraform_data.claim.output]", "s3cret", 0) + `
resource "terraform_data" "claim" {
  input = "roles"
}
`
	h.apply(dir, cfg)
	if _, b := h.lastRequest("POST"); fmt.Sprint(b["groupsClaim"]) != "[roles]" {
		t.Fatalf("create: %v", b)
	}
}
