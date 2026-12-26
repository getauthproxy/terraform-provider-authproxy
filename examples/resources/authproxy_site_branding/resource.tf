resource "authproxy_site" "admin" {
  slug        = "admin"
  name        = "Admin panel"
  backend_url = "https://admin.internal.example.com"
}

resource "authproxy_site_branding" "admin" {
  site   = authproxy_site.admin.slug
  name   = "Example Ltd"
  accent = "#1a73e8"
  # logo = filebase64("${path.module}/logo.png")
}
