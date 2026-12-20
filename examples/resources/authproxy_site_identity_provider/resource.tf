resource "authproxy_site" "admin" {
  slug        = "admin"
  name        = "Admin panel"
  backend_url = "https://admin.internal.example.com"

  initial_identity_providers = ["github"]
}

# A built-in provider the site started with is adopted.
resource "authproxy_site_identity_provider" "github" {
  site              = authproxy_site.admin.slug
  identity_provider = "github"

  # Replacing a site's only provider (a change of identity_provider): attach the new one before detaching the old.
  lifecycle {
    create_before_destroy = true
  }
}

# An organization OIDC provider.
resource "authproxy_site_identity_provider" "okta" {
  site              = authproxy_site.admin.slug
  identity_provider = "okta"
}
