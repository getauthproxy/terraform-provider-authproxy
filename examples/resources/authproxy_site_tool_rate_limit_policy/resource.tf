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

# Every tool of the wiki namespace; the namespace comes from the attachment, so it is attached first.
resource "authproxy_site_tool_rate_limit_policy" "wiki" {
  site   = authproxy_site.agents.slug
  tool   = "${authproxy_site_mcp_server.wiki.namespace}__*"
  policy = authproxy_rate_limit_policy.tools.slug
}
