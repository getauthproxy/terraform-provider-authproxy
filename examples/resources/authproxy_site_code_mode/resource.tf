# A federated MCP site with Code Mode on by default.
resource "authproxy_site" "tools" {
  slug        = "tools"
  name        = "Tools"
  site_type   = "mcp"
  backend_url = "https://mcp.internal.example.com/mcp"
}

resource "authproxy_mcp_server" "wiki" {
  slug = "wiki"
  name = "Wiki"
  url  = "https://wiki.example.com/mcp"
}

resource "authproxy_site_mcp_server" "wiki" {
  site       = authproxy_site.tools.slug
  mcp_server = authproxy_mcp_server.wiki.slug
}

# Code Mode needs a federated MCP server attached and on: depend on its attachment.
resource "authproxy_site_code_mode" "tools" {
  site      = authproxy_site.tools.slug
  code_mode = "default_on"

  depends_on = [authproxy_site_mcp_server.wiki]
}
