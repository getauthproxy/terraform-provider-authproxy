# Read entities made elsewhere (the dashboard, another Terraform root) by slug.

data "authproxy_organization" "current" {}

data "authproxy_identity_provider" "okta" {
  slug = "okta"
}

data "authproxy_site" "admin" {
  slug = "admin"
}

data "authproxy_workload_identity_presets" "all" {}

output "role" {
  value = data.authproxy_organization.current.role
}

output "okta_redirect_uri" {
  value = data.authproxy_identity_provider.okta.redirect_uri
}

output "admin_url" {
  value = data.authproxy_site.admin.url
}

output "preset_ids" {
  value = [for p in data.authproxy_workload_identity_presets.all.presets : p.id]
}
