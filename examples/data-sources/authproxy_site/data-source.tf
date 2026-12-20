# A site made in the dashboard or by another Terraform root.
data "authproxy_site" "admin" {
  slug = "admin"
}

output "admin_url" {
  value = data.authproxy_site.admin.url
}
