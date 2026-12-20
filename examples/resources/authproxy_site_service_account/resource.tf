resource "authproxy_site" "api" {
  slug        = "internal-api"
  name        = "Internal API"
  site_type   = "api"
  backend_url = "https://api.internal.example.com"
}

resource "authproxy_service_account" "deploy" {
  name   = "Deploy pipeline"
  scopes = "mcp:use"
}

# The service account's tokens are accepted on this site.
resource "authproxy_site_service_account" "deploy" {
  site            = authproxy_site.api.slug
  service_account = authproxy_service_account.deploy.slug
}
