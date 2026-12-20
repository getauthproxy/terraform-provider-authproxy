terraform {
  required_providers {
    authproxy = { source = "getauthproxy/authproxy" }
  }
}

provider "authproxy" {
  organization = "acme"
}

resource "authproxy_site" "admin" {
  slug        = "admin"
  name        = "Admin panel"
  backend_url = "https://admin.internal.example.com"
}

# The site's origin secret, in a custom header. Adding this resource never rotates the secret; bump rotate_version
# later to mint a new one, then read it on the site's Backend settings page in the dashboard and give it to the backend
# (it is never in Terraform's state).
resource "authproxy_site_backend_auth" "admin" {
  site           = authproxy_site.admin.slug
  method         = "shared_secret"
  header_name    = "X-Origin-Key"
  rotate_version = 1
}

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

resource "authproxy_site_code_mode" "tools" {
  site      = authproxy_site.tools.slug
  code_mode = "default_on"

  depends_on = [authproxy_site_mcp_server.wiki]
}
