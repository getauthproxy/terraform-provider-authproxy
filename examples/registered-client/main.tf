terraform {
  required_version = ">= 1.11"
  required_providers {
    authproxy = { source = "getauthproxy/authproxy" }
  }
}

provider "authproxy" {
  organization = "acme"
}

# A CLI that signs people in through the browser (loopback redirect) or with a device code.
resource "authproxy_registered_client" "cli" {
  name          = "Acme CLI"
  client_type   = "public"
  redirect_uris = ["http://127.0.0.1:8976/callback"]
  grant_types   = ["authorization_code", "refresh_token", "urn:ietf:params:oauth:grant-type:device_code"]
}

output "cli_client_id" {
  value = authproxy_registered_client.cli.client_id
}
