terraform {
  required_version = ">= 1.11"
  required_providers {
    authproxy = { source = "getauthproxy/authproxy" }
  }
}

provider "authproxy" {
  organization = "acme"
}

variable "okta_client_secret" {
  type      = string
  sensitive = true
  ephemeral = true
}

resource "authproxy_identity_provider" "okta" {
  slug      = "okta"
  name      = "Okta"
  issuer    = "https://acme.okta.com"
  client_id = "0oa1b2c3d4"

  # Write-only: never stored in state. Bump the version to send a new secret.
  client_secret_wo         = var.okta_client_secret
  client_secret_wo_version = 1

  scopes             = "openid email profile groups"
  backchannel_logout = true

  # Optional: outbound token exchange (on-behalf-of tokens for backends and MCP servers). Leave the block out to
  # manage token exchange in the dashboard instead: Terraform then never touches it.
  token_exchange = {
    retain_user_tokens = true
  }
}

output "register_at_okta" {
  value = {
    redirect_uri           = authproxy_identity_provider.okta.redirect_uri
    backchannel_logout_uri = authproxy_identity_provider.okta.backchannel_logout_uri
  }
}
