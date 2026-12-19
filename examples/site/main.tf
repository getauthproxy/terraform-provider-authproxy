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

  session_duration = 28800
  access_requests  = true
}

# An app on a laptop, served through AuthProxy Tunnel (run the connector the dashboard shows).
resource "authproxy_site" "preview" {
  slug   = "preview"
  name   = "Preview"
  tunnel = { local_url_hint = "http://localhost:3000" }
}

output "admin_url" {
  value = authproxy_site.admin.url
}
