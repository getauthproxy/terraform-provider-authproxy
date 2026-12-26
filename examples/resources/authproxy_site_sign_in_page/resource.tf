resource "authproxy_site" "admin" {
  slug        = "admin"
  name        = "Admin panel"
  backend_url = "https://admin.internal.example.com"
}

# https://admin.internal.example.com already serves /login and /login-assets to everybody.
resource "authproxy_site_sign_in_page" "admin" {
  site   = authproxy_site.admin.slug
  path   = "/login"
  assets = ["/login-assets"]
}
