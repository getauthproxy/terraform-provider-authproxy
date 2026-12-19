terraform {
  required_providers {
    authproxy = { source = "getauthproxy/authproxy" }
  }
}

provider "authproxy" {
  organization = "acme"
}

# The site "agents" (an MCP site) is made in the dashboard or with the CLI until authproxy_site exists.

resource "authproxy_mcp_server" "wiki" {
  name = "Wiki"
  url  = "https://wiki.example.com/mcp"
}

resource "authproxy_site_mcp_server" "wiki" {
  site       = "agents"
  mcp_server = authproxy_mcp_server.wiki.slug
  namespace  = "wiki"
}

resource "authproxy_rate_limit_policy" "tools" {
  name                = "Wiki tools"
  requests_per_minute = 30
}

resource "authproxy_site_tool_rate_limit_policy" "wiki" {
  site   = "agents"
  tool   = "${authproxy_site_mcp_server.wiki.namespace}__*"
  policy = authproxy_rate_limit_policy.tools.slug
}

resource "authproxy_site_identity_provider" "github" {
  site              = "agents"
  identity_provider = "github"
  position          = 0

  # Replacing a site's only provider: attach the new one before detaching the old.
  lifecycle {
    create_before_destroy = true
  }
}
