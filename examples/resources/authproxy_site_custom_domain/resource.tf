resource "authproxy_site" "admin" {
  slug        = "admin"
  name        = "Admin panel"
  backend_url = "https://admin.internal.example.com"
}

resource "authproxy_site_custom_domain" "admin" {
  site     = authproxy_site.admin.slug
  hostname = "admin.example.com"
}

output "dns_records" {
  value = [
    authproxy_site_custom_domain.admin.ownership_record,
    authproxy_site_custom_domain.admin.traffic_record,
  ]
}
