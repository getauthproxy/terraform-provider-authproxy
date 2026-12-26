---
page_title: "A team's MCP gateway"
subcategory: ""
description: |-
  A complete example: one MCP address for a team, with GitHub and a wiki behind it, sign-in, tool rules, limits and an audit trail.
---

# A team's MCP gateway

One address for the team's agents. Behind it: GitHub, with each person's own account, and the team's wiki. People sign in;
the deployment job uses its own short-lived token; only the leads and that job use more of the wiki than its reading tools;
a merge or a deletion at GitHub is confirmed by the person whose agent asks for it; and sign-ins, tool calls and configuration
changes are exported.

```terraform
# A team's MCP gateway: one address for the team's agents, with the MCP servers they use behind it, sign-in, rules on who
# may call what, limits, and an export of sign-ins, tool calls and changes.

variable "github_client_id" {
  description = "Of the OAuth app at GitHub; leave it out of the first apply, which gives the redirect URI to register."
  type        = string
  default     = null
}

variable "github_client_secret" {
  type      = string
  sensitive = true
  ephemeral = true
  default   = null
}

variable "wiki_token" {
  type      = string
  sensitive = true
  ephemeral = true
}

variable "siem_url" {
  type      = string
  sensitive = true
  ephemeral = true
}

# --- Who gets in ----------------------------------------------------------------------------------------------------------

resource "authproxy_access_policy" "team" {
  slug  = "platform-team"
  name  = "Platform team"
  rules = { domains = ["example.com"] }
}

resource "authproxy_access_policy" "leads" {
  slug  = "platform-leads"
  name  = "Platform leads"
  rules = { emails = ["ada@example.com", "grace@example.com"] }
}

# Only these may use the write tools: the leads, and the deployment job.
resource "authproxy_service_account" "deploy" {
  slug = "gateway-deploy"
  name = "Deployment job"
}

resource "authproxy_access_policy" "deploy" {
  slug  = "gateway-deploy"
  name  = "Deployment job"
  rules = { service_accounts = [authproxy_service_account.deploy.slug] }
}

# The job signs in with GitHub's own token for it: there is no secret to store or rotate.
resource "authproxy_service_account_workload_identity" "deploy" {
  service_account = authproxy_service_account.deploy.slug
  name            = "GitHub Actions, production"
  preset          = "github-actions"
  fields = {
    repositoryOwnerId = "123456"
    repositoryId      = "456789"
    environment       = "production"
  }
  lifecycle {
    create_before_destroy = true
  }
}

# --- The servers behind it --------------------------------------------------------------------------------------------------

# GitHub, with each person's own account: an agent can do there what its person can, no more.
resource "authproxy_connection_provider" "github" {
  slug             = "gateway-github"
  name             = "GitHub"
  template         = "github"
  client_id        = var.github_client_id
  client_secret_wo = var.github_client_secret

  client_secret_wo_version = 1
}

resource "authproxy_mcp_server" "github" {
  slug      = "gateway-github"
  name      = "GitHub"
  url       = "https://api.githubcopilot.com/mcp/"
  auth_type = "connection"
  user_connection = {
    provider = authproxy_connection_provider.github.slug
  }
}

# The team's wiki, with one token for everybody.
resource "authproxy_mcp_server" "wiki" {
  slug             = "gateway-wiki"
  name             = "Wiki"
  url              = "https://wiki.example.com/mcp"
  auth_type        = "bearer"
  token_wo         = var.wiki_token
  token_wo_version = 1
}

# --- The gateway --------------------------------------------------------------------------------------------------------------

resource "authproxy_site" "gateway" {
  slug        = "team-gateway"
  name        = "Team gateway"
  site_type   = "mcp"
  backend_url = "https://mcp.example.com/mcp" # not called while MCP servers are attached
}

resource "authproxy_site_access_policy" "gateway" {
  for_each = {
    team   = authproxy_access_policy.team.slug
    deploy = authproxy_access_policy.deploy.slug
  }
  site          = authproxy_site.gateway.slug
  access_policy = each.value
}

resource "authproxy_site_service_account" "deploy" {
  site            = authproxy_site.gateway.slug
  service_account = authproxy_service_account.deploy.slug
}

resource "authproxy_site_mcp_server" "github" {
  site       = authproxy_site.gateway.slug
  mcp_server = authproxy_mcp_server.github.slug
  namespace  = "github"

  # The person whose agent asks confirms each call of these, in a browser. Compare the names with the server's own tools.
  tool_rules = [
    { tools = ["merge_pull_request", "delete_*"], confirm = "caller" },
  ]
}

resource "authproxy_site_mcp_server" "wiki" {
  site       = authproxy_site.gateway.slug
  mcp_server = authproxy_mcp_server.wiki.slug
  namespace  = "wiki"
  tool_guard = "watch" # record what the server changes in its own tools

  # Everybody uses the tools named in except: check that they only read. Every other one, also one the server adds later, is
  # for the leads and the deployment job. (A tool that no rule covers is open to everybody the site lets in.)
  tool_rules = [
    {
      tools    = ["*"]
      except   = ["search", "get_*", "list_*"]
      policies = [authproxy_access_policy.leads.slug, authproxy_access_policy.deploy.slug]
    },
  ]
}

# A trial first: nothing is blocked or hidden, only counted. Read the counts in the dashboard, then set mode = "enforce".
resource "authproxy_site_mcp_guardrails" "wiki" {
  site       = authproxy_site.gateway.slug
  mcp_server = authproxy_site_mcp_server.wiki.mcp_server
  guardrails = [
    { name = "No secrets in calls", tools = ["*"], refuse = ["token", "card"] },
    { name = "No secrets in answers", tools = ["*"], hide = ["token", "password"] },
  ]
}

resource "authproxy_rate_limit_policy" "per_person" {
  slug                = "gateway-per-person"
  name                = "Per person"
  requests_per_minute = 120
  requests_per_day    = 10000
}

resource "authproxy_site_rate_limit_policy" "per_person" {
  site   = authproxy_site.gateway.slug
  scope  = "caller"
  policy = authproxy_rate_limit_policy.per_person.slug
}

# --- The record -----------------------------------------------------------------------------------------------------------------

resource "authproxy_export_destination" "siem" {
  slug           = "gateway-siem"
  name           = "SIEM"
  datasets       = ["signins", "tools", "audit"]
  url_wo         = var.siem_url
  url_wo_version = 1
}

output "github_redirect_uri" {
  description = "Register it as the callback URL of the OAuth app at GitHub."
  value       = authproxy_connection_provider.github.redirect_uri
}

output "gateway" {
  description = "What people add to their agents."
  value       = authproxy_site.gateway.url
}
```

## Apply it

1. Give the two secrets as environment variables and apply. `read -rs` (bash and zsh) keeps them out of the screen and the
   shell's history; paste one, then Enter:

   ```shell
   read -rs TF_VAR_wiki_token; export TF_VAR_wiki_token
   read -rs TF_VAR_siem_url; export TF_VAR_siem_url
   terraform apply
   ```

   Every later plan and apply needs them too.
2. Register an OAuth app at GitHub with `github_redirect_uri` as its callback URL. Then apply again with its client id and
   secret:

   ```shell
   export TF_VAR_github_client_id=…
   read -rs TF_VAR_github_client_secret; export TF_VAR_github_client_secret
   terraform apply
   ```
3. People add the `gateway` address to their agents, and sign in. The first time an agent uses a GitHub tool, AuthProxy asks
   its person to connect their account.

The ids of the GitHub organization and repository in the workload identity, the addresses and the email domain are
placeholders: put your own. So are the names of the tools: compare them with what the servers offer.

No secret of this configuration is in the state: the variables are `ephemeral` and go to write-only arguments. To send a new
one, change its `…_wo_version`.
