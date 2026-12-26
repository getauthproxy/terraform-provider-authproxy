variable "github_client_secret" {
  type      = string
  sensitive = true
  ephemeral = true
  default   = null
}

# First apply without client_id and secret; register an OAuth app at GitHub with the redirect_uri below; then set both.
resource "authproxy_connection_provider" "github" {
  slug                     = "github"
  name                     = "GitHub"
  template                 = "github"
  client_id                = "Iv1.0123456789abcdef"
  client_secret_wo         = var.github_client_secret
  client_secret_wo_version = 1
  scopes                   = ["repo", "read:user"]
}

output "github_redirect_uri" {
  value = authproxy_connection_provider.github.redirect_uri
}

# An MCP server called with each person's own GitHub account.
resource "authproxy_mcp_server" "github" {
  slug      = "github"
  name      = "GitHub"
  url       = "https://api.githubcopilot.com/mcp/"
  auth_type = "connection"
  user_connection = {
    provider = authproxy_connection_provider.github.slug
  }
}
