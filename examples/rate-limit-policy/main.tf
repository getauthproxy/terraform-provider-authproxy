terraform {
  required_version = ">= 1.11"
  required_providers {
    authproxy = { source = "getauthproxy/authproxy" }
  }
}

provider "authproxy" {
  organization = "acme"
}

resource "authproxy_rate_limit_policy" "ci" {
  name                = "CI callers"
  description         = "Each CI job's own bucket"
  requests_per_minute = 120
  requests_per_day    = 50000
}

resource "authproxy_service_account" "ci" {
  name              = "CI"
  rate_limit_policy = authproxy_rate_limit_policy.ci.slug
}
