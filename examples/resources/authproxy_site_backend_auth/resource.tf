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
