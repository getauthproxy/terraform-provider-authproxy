variable "okta_client_secret" {
  type      = string
  sensitive = true
  ephemeral = true
}

# The organization's OIDC provider attached below.
resource "authproxy_identity_provider" "okta" {
  slug                     = "okta"
  name                     = "Okta"
  issuer                   = "https://sso.example.com"
  client_id                = "0oa1b2c3d4"
  client_secret_wo         = var.okta_client_secret
  client_secret_wo_version = 1
  scopes                   = "openid email profile groups"
}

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
  identity_provider = authproxy_identity_provider.okta.slug
}
