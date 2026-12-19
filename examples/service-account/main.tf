terraform {
  required_version = ">= 1.11"
  required_providers {
    authproxy = { source = "getauthproxy/authproxy" }
  }
}

# Sign in first: `authproxy login` (add --staging or --profile <name> to match below).
provider "authproxy" {
  organization = "acme"
  # environment = "staging"
  # profile     = "work"
}

resource "authproxy_service_account" "deploy" {
  slug        = "deploy"
  name        = "Deploy pipeline"
  description = "Calls the internal API from CI"
  scopes      = "mcp:use"
}
