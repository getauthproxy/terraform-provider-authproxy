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
}

resource "authproxy_site_mcp_guardrails" "billing" {
  site       = authproxy_site.agents.slug
  mcp_server = authproxy_site_mcp_server.billing.mcp_server

  guardrails = [
    {
      # No mode: a trial. Nothing is refused or hidden yet, only counted; read the counts, then set mode = "enforce".
      name   = "Refunds up to 100"
      tools  = ["create_refund"]
      limits = [{ argument = "amount", min = 0, max = 100 }]
      # Above that, the person whose agent calls has to confirm.
      otherwise = "ask"
    },
    {
      name  = "No card numbers in answers"
      tools = ["*"]
      hide  = ["card"]
      leave = ["order_id"]
    },
  ]
}
