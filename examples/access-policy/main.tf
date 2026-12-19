terraform {
  required_version = ">= 1.11"
  required_providers {
    authproxy = { source = "getauthproxy/authproxy" }
  }
}

provider "authproxy" {
  organization = "acme"
}

# Who gets in: Acme employees signing in through Okta, in the engineering group, from the office network.
resource "authproxy_access_policy" "engineering" {
  slug = "engineering"
  name = "Engineering"
  rules = {
    domains                    = ["acme.com"]
    require_identity_providers = [{ identity_provider = "okta" }]
    groups                     = { identity_provider = "okta", groups = ["eng"] }
    ip_ranges                  = { in = ["203.0.113.0/24"] }
  }
}

# Who is refused, whatever any allow says.
resource "authproxy_access_policy" "contractors_out" {
  slug   = "no-contractors"
  name   = "No contractors"
  effect = "deny"
  rules = {
    # In a deny, empty emails and domains put no condition on the email.
    claim = { identity_provider = "okta", path = ["employeeType"], values = ["contractor"] }
  }
}
