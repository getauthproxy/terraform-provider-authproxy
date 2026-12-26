resource "authproxy_site" "agents" {
  slug        = "agents"
  name        = "Agents"
  site_type   = "mcp"
  backend_url = "https://agents.example.com/mcp"
}

resource "authproxy_mcp_server" "billing" {
  slug = "billing"
  name = "Billing"
  url  = "https://billing.example.com/mcp"
}

resource "authproxy_site_mcp_server" "billing" {
  site       = authproxy_site.agents.slug
  mcp_server = authproxy_mcp_server.billing.slug
  events     = true
}

resource "authproxy_site_event_webhooks" "agents" {
  site  = authproxy_site.agents.slug
  hosts = ["hooks.example.com"]
}
