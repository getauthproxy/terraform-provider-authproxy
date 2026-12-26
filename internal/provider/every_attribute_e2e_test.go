package provider

import (
	"strings"
	"testing"
)

// Attributes no other end-to-end test sets, each sent once and read back without a difference. The contract snapshot (what
// AuthProxy promises to keep for this provider) holds only what these tests send, so an attribute missing here isn't protected.
func TestEndToEndEveryAttributeIsSentOnce(t *testing.T) {
	const account = `resource "authproxy_identity_provider" "okta" {
  name             = "Okta"
  slug             = "okta"
  issuer           = "https://acme.okta.com"
  client_id        = "abc"
  client_secret_wo = "s3cret-value"
  token_exchange   = { client_id = "exchange", exchange_client_secret_wo = "s3cret-exchange", exchange_client_secret_wo_version = 1 }
}
`
	exchange := func(rest string) string {
		return account + `resource "authproxy_mcp_server" "x" {
  name           = "Wiki"
  slug           = "wiki"
  url            = "https://mcp.example.com/mcp"
  auth_type      = "token_exchange"
  token_exchange = { identity_provider = authproxy_identity_provider.okta.slug, subject = "authproxy_jwt", profile = "rfc8693", ` + rest + ` }
}`
	}
	site := func(siteType, rest string) string {
		return `resource "authproxy_site" "x" {
  name        = "Every"
  slug        = "tf-every"
  site_type   = "` + siteType + `"
  backend_url = "https://app.example.com"
` + rest + `
}
`
	}
	cases := map[string][]string{
		"rate limits": {`resource "authproxy_rate_limit_policy" "x" {
  name                = "All"
  slug                = "all"
  requests_per_minute = 1
  requests_per_hour   = 2
  requests_per_day    = 3
  requests_per_week   = 4
  requests_per_month  = 5
}`},
		"access policy": {`resource "authproxy_access_policy" "x" {
  name  = "Where"
  slug  = "where"
  rules = { domains = ["acme.com"], ip_ranges = { not_in = ["203.0.113.0/24"] }, countries = { in = ["FR", "CH"] } }
}`, `resource "authproxy_access_policy" "x" {
  name  = "Where"
  slug  = "where"
  rules = { domains = ["acme.com"], ip_ranges = { not_in = ["198.51.100.0/24"] }, countries = { in = ["FR"] } }
}`},
		"MCP server": {`resource "authproxy_mcp_server" "x" {
  name                  = "Wiki"
  slug                  = "wiki"
  url                   = "https://mcp.example.com/mcp"
  timeout_ms            = 5000
  tool_filter           = { mode = "allow", tools = ["search"] }
  required_scope        = "mcp:wiki"
  identity_jwt          = true
  identity_jwt_audience = "https://wiki.example.com"
}`, `resource "authproxy_mcp_server" "x" {
  name                  = "Wiki"
  slug                  = "wiki"
  url                   = "https://mcp.example.com/mcp"
  identity_jwt          = true
  identity_jwt_audience = "https://wiki2.example.com"
}`},
		"API key": {`resource "authproxy_mcp_server" "x" {
  name          = "Petstore"
  slug          = "petstore"
  kind          = "openapi"
  url           = "https://api.example.com"
  spec_document = jsonencode({ openapi = "3.0.3", info = { title = "P", version = "1" }, paths = { "/pets" = { get = { operationId = "listPets", responses = { "200" = { description = "ok" } } } } } })
  auth_type     = "none"
}`, `resource "authproxy_mcp_server" "x" {
  name             = "Petstore"
  slug             = "petstore"
  kind             = "openapi"
  url              = "https://api.example.com"
  spec_document    = jsonencode({ openapi = "3.0.3", info = { title = "P", version = "1" }, paths = { "/pets" = { get = { operationId = "listPets", responses = { "200" = { description = "ok" } } } } } })
  auth_type        = "api_key"
  token_wo         = "key-value-1"
  token_wo_version = 1
  api_key_in       = "header"
  api_key_name     = "X-Api-Key"
}`},
		"token exchange": {
			exchange(`audience = "api://wiki", scope = "read", requested_token_type = "jwt", subject_audience = "https://acme.okta.com/exchange", subject_token_type = "urn:ietf:params:oauth:token-type:id_token"`),
			exchange(`resource = ["https://wiki.example.com"], scope = "read write", requested_token_type = "access_token", subject_audience = "https://acme.okta.com/two", subject_token_type = "urn:ietf:params:oauth:token-type:jwt", header_name = "X-Token"`),
		},
		"backend token exchange": {account + site("web", "") + `resource "authproxy_site_backend_auth" "x" {
  site   = authproxy_site.x.slug
  method = "token_exchange"
  token_exchange = {
    identity_provider = authproxy_identity_provider.okta.slug, subject = "authproxy_jwt", profile = "rfc8693",
    resource          = ["https://app.example.com"], scope = "read", requested_token_type = "jwt",
    subject_audience  = "https://acme.okta.com/exchange", subject_token_type = "urn:ietf:params:oauth:token-type:jwt"
  }
}`},
		"path rules": {site("web", `  path_rules = [
    { path = "/hook", action = "public", methods = ["POST"], ip = { not_in = ["203.0.113.0/24"] }, country = { in = ["FR"] } },
  ]`)},
		"identity assertion": {
			site("web", `  identity_assertion = { method = "signed_jwt", header_name = "X-Identity", audience = "https://app.example.com", ttl_seconds = 60, algorithm = "ES256" }`),
			site("web", `  identity_assertion = { method = "none" }`),
		},
		"template option": {`resource "authproxy_site" "x" {
  name            = "Every"
  slug            = "tf-every"
  template        = "public_mcp"
  template_option = "deepwiki"
}`},
	}
	for name, configs := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			if name == "template option" && h.contract {
				h.after = append(h.after, func() { h.deleteCreated("mcp-servers/deepwiki") }) // the template makes it, not Terraform
			}
			dir := t.TempDir()
			for _, cfg := range configs {
				h.apply(dir, cfg)
				h.planIsEmpty(dir)
			}
			if st := readState(t, dir); strings.Contains(st, "s3cret-") || strings.Contains(st, "key-value-1") {
				t.Fatalf("a secret is in the state:\n%s", st)
			}
		})
	}
}
