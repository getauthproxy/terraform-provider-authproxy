variable "okta_client_secret" {
  type      = string
  sensitive = true
  ephemeral = true
}

# The organization's OIDC provider the rules below name.
resource "authproxy_identity_provider" "okta" {
  slug                     = "okta"
  name                     = "Okta"
  issuer                   = "https://sso.example.com"
  client_id                = "0oa1b2c3d4"
  client_secret_wo         = var.okta_client_secret
  client_secret_wo_version = 1
  scopes                   = "openid email profile groups"
}

# Who gets in: Acme employees signing in through Okta, in the engineering group, from the office network.
resource "authproxy_access_policy" "engineering" {
  slug = "engineering"
  name = "Engineering"
  rules = {
    domains                    = ["example.com"]
    require_identity_providers = [{ identity_provider = authproxy_identity_provider.okta.slug }]
    groups                     = { identity_provider = authproxy_identity_provider.okta.slug, groups = ["eng"] }
    ip_ranges                  = { in = ["203.0.113.0/24"] }
  }
}

# Who is refused, whatever any allow says.
resource "authproxy_access_policy" "no_contractors" {
  slug   = "no-contractors"
  name   = "No contractors"
  effect = "deny"
  rules = {
    # In a deny, empty emails and domains put no condition on the email.
    claim = { identity_provider = authproxy_identity_provider.okta.slug, path = ["employeeType"], values = ["contractor"] }
  }
}

# Employees, but only from Claude on the web (for an MCP site).
resource "authproxy_access_policy" "claude_only" {
  name = "Employees with Claude"
  rules = {
    domains = ["example.com"]
    clients = { hosts = ["claude.ai"] }
  }
}

# Members of a GitHub team, signing in with the built-in GitHub provider.
resource "authproxy_access_policy" "platform_team" {
  name = "Platform team"
  rules = {
    domains = ["*"]
    github  = { teams = ["example-org/platform"] }
  }
}
