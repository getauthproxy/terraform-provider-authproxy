resource "authproxy_access_policy" "staff" {
  name  = "Staff"
  rules = { domains = ["example.com"] }
}

# A web app in front of a backend reachable from the internet.
resource "authproxy_site" "admin" {
  slug        = "admin"
  name        = "Admin panel"
  backend_url = "https://admin.internal.example.com"

  session_duration = 28800
  access_requests  = true

  # No sign-in for the health check; /billing needs a second policy as well.
  path_rules = [
    { path = "/health", action = "public" },
    { path = "/billing", action = "restrict", policies = [authproxy_access_policy.staff.slug] },
  ]
}

# An app on a laptop, served through AuthProxy Tunnel (run the connector the dashboard shows).
resource "authproxy_site" "preview" {
  slug   = "preview"
  name   = "Preview"
  tunnel = { local_url_hint = "http://localhost:3000" }
}

# An MCP site from a template: no backend of your own.
resource "authproxy_site" "demo" {
  slug     = "mcp-demo"
  name     = "MCP demo"
  template = "public_mcp"
}

output "admin_url" {
  value = authproxy_site.admin.url
}
