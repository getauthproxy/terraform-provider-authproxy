data "authproxy_identity_provider" "okta" {
  slug = "okta"
}

output "okta_redirect_uri" {
  value = data.authproxy_identity_provider.okta.redirect_uri
}
