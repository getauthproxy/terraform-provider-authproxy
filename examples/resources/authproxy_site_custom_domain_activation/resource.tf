resource "authproxy_site" "admin" {
  slug        = "admin"
  name        = "Admin panel"
  backend_url = "https://admin.internal.example.com"
}

resource "authproxy_site_custom_domain" "admin" {
  site     = authproxy_site.admin.slug
  hostname = "admin.example.com"
}

# After the two DNS records exist: see the page of authproxy_site_custom_domain for the whole of it.
resource "authproxy_site_custom_domain_activation" "admin" {
  site     = authproxy_site_custom_domain.admin.site
  hostname = authproxy_site_custom_domain.admin.hostname
  primary  = true
}
