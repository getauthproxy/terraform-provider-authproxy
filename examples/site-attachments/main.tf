terraform {
  required_providers {
    authproxy = { source = "getauthproxy/authproxy" }
  }
}

provider "authproxy" {
  organization = "acme"
}

resource "authproxy_site" "agents" {
  slug        = "agents"
  name        = "Agents"
  site_type   = "mcp"
  backend_url = "https://agents.example.com/mcp"
}

resource "authproxy_mcp_server" "wiki" {
  name = "Wiki"
  url  = "https://wiki.example.com/mcp"
}

resource "authproxy_site_mcp_server" "wiki" {
  site       = authproxy_site.agents.slug
  mcp_server = authproxy_mcp_server.wiki.slug
  namespace  = "wiki"
}

resource "authproxy_rate_limit_policy" "tools" {
  name                = "Wiki tools"
  requests_per_minute = 30
}

resource "authproxy_site_tool_rate_limit_policy" "wiki" {
  site   = authproxy_site.agents.slug
  tool   = "${authproxy_site_mcp_server.wiki.namespace}__*"
  policy = authproxy_rate_limit_policy.tools.slug
}

resource "authproxy_site_identity_provider" "github" {
  site              = authproxy_site.agents.slug
  identity_provider = "github"

  # Replacing a site's only provider: attach the new one before detaching the old.
  lifecycle {
    create_before_destroy = true
  }
}
