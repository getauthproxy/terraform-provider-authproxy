resource "authproxy_service_account" "deploy" {
  slug        = "deploy" # optional: made from name. Changing it replaces the account
  name        = "Deploy pipeline"
  description = "Calls the internal API from CI"
  scopes      = "mcp:use" # the default scopes of its tokens
}

# Tokens and workload identities are not managed by Terraform (a token minted by Terraform would sit in state):
# mint them in the dashboard or with the AuthProxy CLI.
