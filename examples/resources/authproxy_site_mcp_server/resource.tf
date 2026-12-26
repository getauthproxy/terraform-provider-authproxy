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

resource "authproxy_access_policy" "editors" {
  name  = "Wiki editors"
  rules = { emails = ["ada@example.com", "grace@example.com"] }
}

resource "authproxy_site_mcp_server" "wiki" {
  site                    = authproxy_site.agents.slug
  mcp_server              = authproxy_mcp_server.wiki.slug
  namespace               = "wiki"
  required_scope_override = "mcp:wiki"

  # Record what the server changes in its own tools.
  tool_guard = "watch"

  # Everyone allowed on the site may read; only editors may call the write tools, and they confirm each deletion.
  tool_rules = [
    { tools = ["edit_*", "delete_page"], policies = [authproxy_access_policy.editors.slug] },
    { tools = ["delete_page"], confirm = "caller" },
  ]
}
