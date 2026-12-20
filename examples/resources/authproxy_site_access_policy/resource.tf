resource "authproxy_site" "admin" {
  slug        = "admin"
  name        = "Admin panel"
  backend_url = "https://admin.internal.example.com"
}

resource "authproxy_access_policy" "engineering" {
  name  = "Engineering"
  rules = { domains = ["example.com"] }
}

resource "authproxy_site_access_policy" "engineering" {
  site          = authproxy_site.admin.slug
  access_policy = authproxy_access_policy.engineering.slug
}
