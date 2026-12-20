# AuthProxy Terraform provider

Manage [AuthProxy](https://authproxy.app) as code: sites, identity providers, access policies, service accounts,
MCP servers, rate-limit policies and their attachments. Apache-2.0.

> **Status: in development.** Not published on the Terraform Registry yet. It has the provider, sign-in,
> `authproxy_service_account`, `authproxy_identity_provider` and `authproxy_access_policy`; the other resources follow. Design: AuthProxy ADR-067.

## Sign-in: no token to configure

The provider has no token argument and reads no token variable. You sign in once with the
[AuthProxy CLI](https://github.com/getauthproxy/cli) (device code, in your browser), and the provider asks the CLI
for a fresh access token on each run, the way the Google provider uses `gcloud`:

```sh
brew install getauthproxy/tap/authproxy   # or see the CLI's README
authproxy login                            # --staging, --profile <name> as needed
terraform plan
```

The provider runs `authproxy auth print-access-token --format json` (CLI 0.5.0 or later), always naming the
environment and profile it was configured with: the CLI's own `AUTHPROXY_ENV` / `AUTHPROXY_PROFILE` from your shell
never reach it, and a token for another environment or profile is refused. The CLI refreshes the token under a lock
and stays the only program that reads or writes its credentials file. A plan needs a read sign-in; an apply needs a
write one (`authproxy login` without `--read-only`).

There is **no non-interactive sign-in yet**: an unattended CI pipeline can't use this version. Machine and CI
access (workload identity, no stored secret) comes in a later release.

## Configuration

```hcl
terraform {
  required_providers {
    authproxy = { source = "getauthproxy/authproxy" }
  }
}

provider "authproxy" {
  organization = "acme"      # or AUTHPROXY_ORGANIZATION; each resource can override it
  environment  = "prod"      # prod (default) or staging; or AUTHPROXY_ENV
  profile      = "default"   # a CLI sign-in (`authproxy login --profile <name>`); or AUTHPROXY_PROFILE
  # cli_path   = "/opt/bin/authproxy"   # or AUTHPROXY_CLI, when it isn't `authproxy` on your PATH
}
```

Terraform 1.11 or later.

At configure time the provider reads AuthProxy's operation index (`GET /api/_manifest?index=true`): when AuthProxy
lacks an operation this provider version calls, the plan stops before anything is read or written, naming the
operations (upgrade the provider when AuthProxy renamed them; pin an earlier version against an older AuthProxy).

## Resources

### `authproxy_service_account`

```hcl
resource "authproxy_service_account" "deploy" {
  slug              = "deploy"            # optional; made from name. Changing it replaces the account
  name              = "Deploy pipeline"
  description       = "Calls the internal API from CI"
  scopes            = "mcp:use"           # default scopes of its tokens
  rate_limit_policy = "ci-limits"         # optional
}
```

Tokens and workload identities are not managed by Terraform: a token minted by Terraform would sit in state. Mint
them in the dashboard or with the CLI.

Values are checked in the plan as AuthProxy stores them: `scopes` separated by single spaces, `name` and
`description` without leading or trailing spaces. Changing the organization (on the resource, or the provider's
`organization` it inherits) replaces the account. An account deleted outside Terraform is planned for creation
again; but when the whole organization is invisible to the sign-in (another environment or profile, a removed
membership), plan and destroy stop with an error instead.

Import with `terraform import authproxy_service_account.deploy acme/deploy`, or with an `import` block and
`identity = { organization = "acme", slug = "deploy" }` (Terraform 1.12+).

### `authproxy_identity_provider`

An organization's OpenID Connect provider (Okta, Entra ID, Keycloak, Auth0, …). The built-ins (`google`, `github`,
`microsoft`) are not resources. See [examples/identity-provider](examples/identity-provider/main.tf).

```hcl
resource "authproxy_identity_provider" "okta" {
  slug                     = "okta"
  name                     = "Okta"
  issuer                   = "https://acme.okta.com"
  client_id                = "0oa1b2c3d4"
  client_secret_wo         = var.okta_client_secret   # write-only: never in state
  client_secret_wo_version = 1                        # bump to send a new secret
}
```

- **The client secret is write-only** (Terraform 1.11+): it is sent when the provider is created, when
  `client_secret_wo_version` changes, and when `issuer` changes (AuthProxy requires the secret with a new issuer, so it
  is never sent where it wasn't entered for). It is never stored in state or plan, and never read back. Changing only
  the secret's value plans nothing: bump the version. A plan that changes `issuer` without a new version warns that the
  secret goes out with it.
- `issuer` has no trailing slash (AuthProxy strips it; write `https://acme.auth0.com`, not `https://acme.auth0.com/`).
- Every other setting is managed: scopes, claims (`email_claim`, `name_claim`, `sub_claim`, `groups_claim`),
  `use_userinfo`, `assume_email_verified`, `display_name`, `redirect`, `backchannel_logout`, `rp_logout`, and the ID-JAG
  settings (`id_jag`, `id_jag_issuer`, `id_jag_assume_email_verified`: owners and admins only). A setting removed from
  the configuration goes back to its default, except `display_name` and `redirect`, which keep their current value.
  `display_name` is sent only when the configuration sets it (60 characters at most; a provider created without one
  takes its `name`, up to 100).
- Settings the create doesn't take (logout, `redirect`, ID-JAG) are applied by an update right after it. If AuthProxy
  refuses that update (an ID-JAG setting by a member, an ID-JAG issuer off the issuer's origin), the new provider is
  deleted and the apply fails with nothing in state. Leave the ID-JAG settings to an owner or admin.
- Clearing `description` needs AuthProxy's fix for clearing an IdP description (monorepo PR, ADR-067); until it is
  deployed, a cleared description fails the apply with an inconsistent result.
- Outputs to register at the IdP: `redirect_uri`, `backchannel_logout_uri`, `post_logout_redirect_uri`. They carry
  AuthProxy's id for the provider, so changing `slug` or `organization` (a replacement) changes them: register the new
  URIs at the IdP.
- Changing `issuer` or `client_id` drops every stored IdP grant (users sign in again).
- Outbound token exchange (ADR-033) is the optional `token_exchange` block: `retain_user_tokens`, `token_endpoint` (on
  the issuer's origin), a separate `client_id` with `client_auth`, and its secret as the write-only
  `exchange_client_secret_wo` + `exchange_client_secret_wo_version`. **Without the block, token exchange is not
  managed**: nothing is sent, the server's settings never show as drift, and removing the block later stops managing
  it without resetting anything (the plan warns). With the block, the whole block is applied on every change.
- The exchange secret is sent when the block is first applied (create, import, newly managed), when its version or
  `client_id` changes, and when `issuer` changes; the plan refuses a separate client without its secret then, and a
  secret without a separate client. Turning `retain_user_tokens` off deletes users' stored IdP tokens, and AuthProxy
  refuses it (`in_use`) while backends or MCP servers exchange them.
- Taking over token exchange set in the dashboard: an import reads it into the block, so the plan shows a real diff
  (and, without the block, its removal from management). Adding the block later to a provider that has settings
  Terraform didn't manage plans a warning listing what the block replaces (`retain_user_tokens` true → false deletes
  every stored user token; an endpoint override or a separate client left out is cleared). Copy the current values
  into the block to keep them.
- With the block absent, an issuer change that needs the exchange secret again (a separate exchange client set in the
  dashboard) is refused by AuthProxy: add the block, with the secret, in the same change.
- After an import, state has no `client_secret_wo_version`: the first apply sets it and sends the secret once.
- A provider still attached to a site can't be deleted (AuthProxy answers `in_use`): detach it first.

### `authproxy_access_policy`

One rule: `effect` (`allow`, the default, or `deny`) and `rules`, whose conditions must all hold (values inside one
condition are alternatives). See [examples/access-policy](examples/access-policy/main.tf).

```hcl
resource "authproxy_access_policy" "engineering" {
  name  = "Engineering"
  rules = {
    domains                    = ["acme.com"]
    require_identity_providers = [{ identity_provider = "okta" }]
    groups                     = { identity_provider = "okta", groups = ["eng"] }
    ip_ranges                  = { in = ["203.0.113.0/24"] }
  }
}
```

- Conditions: `emails`, `domains` (lowercase; `*` alone admits every signed-in user), `require_identity_providers`
  (with Entra `tenants` for the built-in `microsoft`), `service_accounts`, `ip_ranges` and `countries` (`in` or
  `not_in`), `groups`, `claim` (string values only in this version), `github` (`orgs`, `teams`).
- A condition removed from the configuration is removed from the policy; lists go back to empty.
- A policy whose stored rules this version can't express (a number or boolean claim value, rules a newer AuthProxy
  added) is refused at read time instead of being rewritten: manage it in the dashboard.
- Outputs: `allows_everyone`, `warnings` (AuthProxy's warnings about the rule).
- A change applies to every site the policy is attached to. A policy still attached can't be deleted (`in_use`).

### `authproxy_rate_limit_policy`

```hcl
resource "authproxy_rate_limit_policy" "api" {
  name                = "API callers"
  requests_per_minute = 60
  requests_per_day    = 10000
}
```

- Up to five limits: `requests_per_minute`, `_hour`, `_day`, `_week`, `_month`; at least one (checked at plan time,
  with AuthProxy's upper bounds). A limit removed from the configuration is removed from the policy.
- A change applies to every site, tool rule and service account using it. A policy still in use can't be deleted
  (AuthProxy answers `in_use`): remove it there first.
- Use it with `authproxy_service_account.rate_limit_policy`; site and tool attachments come with the attachment
  resources.

### `authproxy_mcp_server`

```hcl
resource "authproxy_mcp_server" "wiki" {
  name             = "Wiki"
  url              = "https://wiki.example.com/mcp"
  auth_type        = "bearer"
  token_wo         = var.wiki_token
  token_wo_version = 1
}
```

- `kind`: `mcp` (an MCP endpoint in `url`) or `openapi` (a REST API from `spec_url` or `spec_document`; `url` is its base
  URL, the spec's first server when not set). Changing `kind` replaces the server.
- `auth_type`: `none`, `bearer`, `api_key` (`api_key_in`, `api_key_name`), `shared_secret` (`secret_header_name`),
  `token_exchange` (the `token_exchange` block) or `connection` (the `user_connection` block; owners and admins).
- `token_wo` is write-only (Terraform 1.11+): sent on create, when `token_wo_version` or `auth_type` changes, and when
  `url` moves to another host (AuthProxy refuses a move without it). A shared secret AuthProxy generates (no `token_wo`)
  isn't stored in state: give your own, or rotate it in the dashboard or CLI to read it once.
- `identity_headers` / `identity_jwt`: AuthProxy's default when never set (on for an https URL you add); without
  `identity_jwt`, the JWT's settings are AuthProxy's too, left as they are. Moving a server that receives identity to
  another host needs both set explicitly.
- An unrelated change doesn't send the auth type, the token-exchange target or the connection link again (AuthProxy
  would re-check them against the identity provider, the connection provider and every attached site).
- `tunnel`: serve a private server through AuthProxy Tunnel (no `url`); connector keys stay in the dashboard and CLI.
  Removing the block needs `url`.
- `spec_document` can't be read back: an import plans it once. Neither can `token_wo_version`: an import with it in the
  configuration plans it once, and that apply sends `token_wo` again. A change applies to every site the server is attached
  to; a server still attached can't be deleted (`in_use`).

### `authproxy_registered_client`

```hcl
resource "authproxy_registered_client" "cli" {
  name          = "Acme CLI"
  client_type   = "public"
  redirect_uris = ["http://127.0.0.1:8976/callback"]
}
```

- `client_type` `public` or `confidential`; changing it (or the slug) replaces the client, with a new `client_id`.
- A confidential client's secret is generated by AuthProxy and shown once: Terraform never stores it (the plan warns on
  create). To read one, rotate it in the dashboard or with `authproxy registered-clients rotate-secret` (see its
  `--help`) with overlap `0`: the secret made at create was never shown but stays valid 24 h by default.
- `grant_types` (`authorization_code` and `refresh_token` when not set) and `redirect_uris` are sent whole on every
  change; a removed grant or URI applies to the next request (live tokens stay until revoked in the dashboard or CLI).
- Output: `client_id`. A client still attached to a site can't be deleted (`in_use`); a destroy needs the `sites:delete`
  permission (owners and admins), as in the dashboard, and revokes the client's tokens.

### `authproxy_site`

```hcl
resource "authproxy_site" "admin" {
  slug        = "admin"
  name        = "Admin panel"
  backend_url = "https://admin.internal.example.com"

  session_duration = 28800
  access_requests  = true
}
```

- One of `backend_url` (reachable from the internet), `template` (`sample_app`, `public_mcp`, `openapi_petstore`: a site
  that needs no backend) or `tunnel = { local_url_hint = "http://localhost:3000" }` (an app on your machine, through
  AuthProxy Tunnel). Moving between `backend_url` and `tunnel` is an in-place change. `template` (and `template_option`)
  is used at create only: to move a template site to your own backend, remove `template` and set `backend_url` (in
  place); a later change of `template` changes nothing (a warning says so).
- `site_type` `web` (default), `mcp` or `api`; a template decides it (leave it out). Changing the type is in place and is
  written first (to `web`, right after the backend, which must then be an origin): leaving `mcp` turns MCP Apps off,
  `web` turns ID-JAG off; Code Mode stays as it is. `enabled = false` is written first (a new site never serves),
  `enabled = true` last.
- Settings not set go back to AuthProxy's defaults (`enabled` true, sessions 86400 s / refresh / 604800 s, client
  registration on for any host, attributes trusted 8 hours, MCP Apps / ID-JAG / access requests off).
  `identity_assertion` not set is left to AuthProxy (`none`, or the template's); `header_name`, `audience`,
  `ttl_seconds` and `algorithm` are for `method = "signed_jwt"` only. Only the settings that changed are written, one
  call per group.
- If a setting is refused right after the create (`mcp_apps`, `id_jag` and `access_requests` are for owners and admins;
  ID-JAG can be off on a deployment), the new site is deleted again and nothing is kept, so the next apply creates it
  afresh. A member can't delete a site: the error then names the site to delete in the dashboard (or to import).
- The name is fixed at creation: a change is a plan error; keep it, or change the slug to replace the site. `slug` and
  `organization` replace the site, which deletes it and signs everyone out.
- A new site gets the built-ins in `initial_identity_providers` (default `google`, `github`; used at create only) and its
  own `<slug>-access` access policy allowing whoever created it. Manage the providers with
  `authproxy_site_identity_provider` (it adopts the built-ins). After an import, the first apply records
  `initial_identity_providers` from the configuration (no call). The `<slug>-access` policy isn't managed here; AuthProxy
  deletes it with the site unless another site uses it.
- `path_rules` (web and api sites): `public` paths need no sign-in, `restrict` paths need extra policies; the whole list,
  compared in AuthProxy's normal form (a public path's trailing `/` and default `GET` are no diff). Going to `mcp`, they
  are removed before the type. `public_requests_per_minute` (default 120) is the per-IP limit on public paths. Not set
  = none: rules AuthProxy holds (after an import, say) are removed, and the plan warns when that removes restrict rules.
  Moving an api site's base path with new restrict rules writes the held rules plus the new ones before the backend; a
  rule under the old base path can only follow the backend (the plan warns about the gap).
- `tool_rules` on `authproxy_site_mcp_server` (mcp sites): the whole list; not set = none (the plan warns when that
  removes rules AuthProxy holds). They never lag behind an attachment that serves: a new attachment with rules is attached
  disabled, given its rules, then enabled; on update the rules go first (after the attach when it disables the server),
  and refused rules change nothing else. A rule field this provider doesn't know (a newer AuthProxy) is an error, never
  dropped.
- Not here: backend authentication and Code Mode, which AuthProxy checks against the site's attachments: they are
  `authproxy_site_backend_auth` and `authproxy_site_code_mode` (below). Read only: `backend_auth_method`,
  `code_mode`; outputs `url`, `subdomain`, `site_id`.
- Destroy deletes the site (confirmed with its name): its configuration, sessions and tokens go. Import by id
  (`<organization>/<slug>`) or identity.

### `authproxy_site_backend_auth` and `authproxy_site_code_mode`

```hcl
resource "authproxy_site_backend_auth" "admin" {
  site           = authproxy_site.admin.slug
  method         = "shared_secret"
  header_name    = "X-Origin-Key"
  rotate_version = 1
}

resource "authproxy_site_code_mode" "tools" {
  site      = authproxy_site.tools.slug
  code_mode = "default_on"

  depends_on = [authproxy_site_mcp_server.wiki]
}
```

- One of each per site (id `<organization>/<site>`), split from `authproxy_site` because AuthProxy checks them against
  the site's attachments, which depend on the site. Create adopts what the site holds; import by id or identity.
- `authproxy_site_backend_auth`: `method` `none`, `shared_secret` (`header_name`, `X-AuthProxy-Secret` when not set) or
  `token_exchange` (the `token_exchange` block, as on `authproxy_mcp_server`). A new site sends the organization's
  origin secret. The secret is never in state. `rotate_version` is a counter you bump to rotate: adding the resource (or
  importing it) never rotates, it records the value; each later change mints a new secret (the plan warns), which you
  read on the site's Backend settings page in the dashboard (Reveal) and give the backend; the old one stops at once. A
  change while the method isn't `shared_secret` does nothing, and switching to `shared_secret` later doesn't rotate
  either. Token exchange of the users' IdP tokens (`subject = "idp_token"`) needs the identity provider attached to the
  site for sign-in: reference that `authproxy_site_identity_provider` (or `depends_on`), so it is attached first and
  detached last. Token exchange and public paths exclude each other: going from one to the other takes two applies
  (remove the public `path_rules` first, or switch off `token_exchange` first).
- Destroying it (or moving it to another site) sets the old site's method to `none`: its backend then gets no origin
  credential from AuthProxy, and the plan warns. To stop managing it without that reset:
  `removed { from = authproxy_site_backend_auth.admin  lifecycle { destroy = false } }`.
- `authproxy_site_code_mode`: `off`, `opt_in`, `default_on` or `enforced`. Anything but `off` needs an `mcp` site with an
  MCP server or REST API attached and on (depend on that `authproxy_site_mcp_server`) and an organization where a user
  has signed in once (or raised limits). Destroy sets it to `off`.

### Site attachments

`authproxy_site_identity_provider`, `authproxy_site_access_policy`, `authproxy_site_service_account`,
`authproxy_site_mcp_server`, `authproxy_site_registered_client`, `authproxy_site_rate_limit_policy` (per scope) and
`authproxy_site_tool_rate_limit_policy` (per tool rule) attach an organization entity to a site.

```hcl
resource "authproxy_site_mcp_server" "wiki" {
  site                    = "agents"
  mcp_server              = authproxy_mcp_server.wiki.slug
  namespace               = "wiki"
  required_scope_override = "mcp:wiki"
}

resource "authproxy_site_rate_limit_policy" "callers" {
  site   = "agents"
  scope  = "caller"
  policy = authproxy_rate_limit_policy.api.slug
}
```

- Id and import: `<organization>/<site>/<key>` (the entity's slug, the scope, or the tool rule), or an identity block.
- Changing the site or the key replaces the attachment; its settings (`policy`, the MCP `namespace`, `enabled` and
  overrides) change in place by attaching again. Detached outside Terraform: the next plan attaches it again.
- Order is display only (the sign-in buttons, the lists in the dashboard; it never changes who gets in) and is not managed
  by Terraform: a new attachment goes last, existing ones keep their place, and a reorder in the dashboard is no change.
  Set the order in the dashboard. An ordered resource with a single owner (say `authproxy_site_attachment_order`) can
  come in a later version if users ask for it.
- A create never takes over an attachment made outside Terraform (attaching again would overwrite its settings): it fails
  and names the `terraform import` command. Exception: the built-in identity providers a new site starts with are adopted.
- A web site keeps at least one identity provider: destroying the last one removes it from state with a warning and it
  stays on the site. To replace a site's only provider, use `lifecycle { create_before_destroy = true }` (below), or the
  old one stays beside the new one.
- `-replace` (or a taint) of an attachment that has `create_before_destroy`: the new instance attaches the same key
  before the old one is destroyed. A built-in identity provider is adopted and stays (the old instance doesn't detach
  what its replacement holds); anything else fails as "Already attached": replace it without `create_before_destroy`.
- The provider attaches and detaches one at a time per site (older AuthProxy versions check, then write). The lock is
  per provider process: two provider aliases on one organization don't share it (current AuthProxy is race-safe anyway).
- Permissions: every attach and detach needs `dashboard:write` and the `sites:edit` permission (owners, admins,
  members); a viewer's plan works, its apply is refused.

```hcl
resource "authproxy_site_identity_provider" "github" {
  site              = "admin"
  identity_provider = "github"

  # Replacing a site's only provider (a change of identity_provider): attach the new one first.
  lifecycle {
    create_before_destroy = true
  }
}
```
- AuthProxy's own site rules apply at apply time: service accounts, registered clients and rate limits on MCP / API sites,
  MCP servers on MCP sites, tool limits on a federated MCP site with that namespace.

## Data sources

Read what already exists, for example a site or an identity provider made in the dashboard or by another Terraform root:

```hcl
data "authproxy_identity_provider" "okta" {
  slug = "okta"
}

data "authproxy_site" "admin" {
  slug = "admin"
}

output "redirect_uri" {
  value = data.authproxy_identity_provider.okta.redirect_uri
}
```

- `authproxy_site`, `authproxy_service_account`, `authproxy_identity_provider`, `authproxy_access_policy`,
  `authproxy_rate_limit_policy`, `authproxy_mcp_server`, `authproxy_registered_client`: one by `slug` (and `organization`,
  the provider's when not set), with the attributes of the resource of the same name that AuthProxy holds. Never a secret:
  write-only arguments and their `_version` counters are not there, nor the site's create-only `template_option` and
  `initial_identity_providers`, nor an MCP server's inline `spec_document` (AuthProxy doesn't return it). The built-in
  identity providers (`google`, `github`, `microsoft`) have no settings to read.
- `authproxy_organization`: one of your organizations by `slug` (the provider's when not set): `name`, your `role`, its
  `subscription_tier`.
- `authproxy_workload_identity_presets`: the CI and cloud platforms a workload identity can name as a preset (ADR-060).
- A slug that doesn't exist is an error naming the organization and the slug; an organization your sign-in can't see is
  the same error as for resources. A customer organization you can only view as an AuthProxy operator is refused: its
  configuration never goes into a state file. There are no list data sources.

## Development

Go (the version in `go.mod`; `GOTOOLCHAIN=auto` fetches it). `make test` runs the unit tests and the end-to-end
tests, which drive the real `terraform` binary (when it is on PATH) against a fake AuthProxy API and a fake CLI.
See [CONTRIBUTING.md](CONTRIBUTING.md).

`internal/provider/required-operations.json` lists every registry operation the provider calls. With
`AUTHPROXY_TF_CONTRACT_RECORD=<file>` the provider appends, per call, the field names it sent and decoded (no body or
query value; the concrete path, so the organization's and objects' slugs); AuthProxy's contract run (`make test-terraform-provider`) turns them into its `terraform-contract.json`, which
fails a dashboard test when the registry removes or renames anything the released provider uses, and checks that this
list equals the operations the end-to-end tests call.

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
