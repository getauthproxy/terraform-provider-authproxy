package provider

import (
	"net/http"
	"strings"
	"testing"
)

// Everything deleted outside Terraform: the next plan creates it again, on a Terraform that keeps no resource identity too
// (CI runs the tests named Outside on 1.11). The other entities have a test of their own.
func TestEndToEndAttachmentsAndSettingsDeletedOutside(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	cfg := `
resource "authproxy_service_account" "x" {
  name = "Gone"
  slug = "tf-gone"
}
resource "authproxy_access_policy" "x" {
  name  = "Gone"
  slug  = "tf-gone"
  rules = { emails = ["ann@acme.com"] }
}
resource "authproxy_rate_limit_policy" "x" {
  name                = "Gone"
  slug                = "tf-gone"
  requests_per_minute = 10
}
resource "authproxy_registered_client" "x" {
  name          = "Gone"
  slug          = "tf-gone"
  client_type   = "public"
  redirect_uris = ["https://app.example.com/callback"]
}
resource "authproxy_mcp_server" "x" {
  name = "Gone"
  slug = "tf-gone"
  url  = "https://mcp.example.com/mcp"
}
resource "authproxy_site" "x" {
  name        = "Gone"
  slug        = "tf-gone"
  site_type   = "mcp"
  backend_url = "https://app.example.com"
}
resource "authproxy_site_identity_provider" "x" {
  site              = authproxy_site.x.slug
  identity_provider = "google"
}
resource "authproxy_site_service_account" "x" {
  site            = authproxy_site.x.slug
  service_account = authproxy_service_account.x.slug
}
resource "authproxy_site_access_policy" "x" {
  site          = authproxy_site.x.slug
  access_policy = authproxy_access_policy.x.slug
}
resource "authproxy_site_registered_client" "x" {
  site              = authproxy_site.x.slug
  registered_client = authproxy_registered_client.x.slug
}
resource "authproxy_site_mcp_server" "x" {
  site       = authproxy_site.x.slug
  mcp_server = authproxy_mcp_server.x.slug
  namespace  = "gone"
}
resource "authproxy_site_rate_limit_policy" "x" {
  site   = authproxy_site.x.slug
  scope  = "caller"
  policy = authproxy_rate_limit_policy.x.slug
}
resource "authproxy_site_tool_rate_limit_policy" "x" {
  site   = authproxy_site.x.slug
  tool       = "gone__*"
  policy = authproxy_rate_limit_policy.x.slug
  depends_on = [authproxy_site_mcp_server.x]
}
resource "authproxy_site_backend_auth" "x" {
  site   = authproxy_site.x.slug
  method = "none"
}
resource "authproxy_site_mcp_guardrails" "x" {
  site       = authproxy_site.x.slug
  mcp_server = authproxy_site_mcp_server.x.mcp_server
  guardrails = [{ name = "Cards", tools = ["*"], refuse = ["card"] }]
}
resource "authproxy_site_event_webhooks" "x" {
  site  = authproxy_site.x.slug
  hosts = ["hooks.example.com"]
}
resource "authproxy_site_branding" "x" {
  site = authproxy_site.x.slug
  name = "Bakery"
}
resource "authproxy_site_custom_domain" "x" {
  site     = authproxy_site.x.slug
  hostname = "gone.example.com"
}
resource "authproxy_site_code_mode" "x" {
  site       = authproxy_site.x.slug
  code_mode  = "off"
  depends_on = [authproxy_site_mcp_server.x]
}
`
	h.apply(dir, cfg)
	again := func(what string, creates string) {
		t.Helper()
		code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false")
		if code != 2 || !strings.Contains(out, "Plan: "+creates+" to add, 0 to change, 0 to destroy") {
			t.Fatalf("%s: want %s to add (%d):\n%s", what, creates, code, out)
		}
	}
	h.mustCall(http.MethodPost, h.path("sites/tf-gone/access-policies/detach"), map[string]any{"accessPolicy": "tf-gone"})
	h.mustCall(http.MethodPost, h.path("sites/tf-gone/service-accounts/detach"), map[string]any{"serviceAccount": "tf-gone"})
	again("two detached", "2")
	h.mustCall(http.MethodDelete, h.path("sites/tf-gone?confirm=Gone"), nil)
	again("the site deleted, and all its parts with it", "14")
	h.deleteOutside("service-accounts", "tf-gone")
	again("the service account too", "15")
}
