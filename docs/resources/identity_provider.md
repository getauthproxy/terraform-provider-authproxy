---
page_title: "authproxy_identity_provider Resource - AuthProxy"
subcategory: "Organization entities"
description: |-
  An organization's OpenID Connect identity provider (Okta, Entra ID, Keycloak, Auth0, …), attached to sites with authproxy_site_identity_provider. The built-ins (google, github, microsoft) are not resources. The client secret is write-only: it never goes to state.
---

# authproxy_identity_provider (Resource)

An organization's OpenID Connect identity provider (Okta, Entra ID, Keycloak, Auth0, …), attached to sites with `authproxy_site_identity_provider`. The built-ins (`google`, `github`, `microsoft`) are not resources. The client secret is write-only: it never goes to state.

## Example Usage

```terraform
variable "okta_client_secret" {
  type      = string
  sensitive = true
  ephemeral = true
}

resource "authproxy_identity_provider" "okta" {
  slug      = "okta"
  name      = "Okta"
  issuer    = "https://sso.example.com"
  client_id = "0oa1b2c3d4"

  # Write-only: never stored in state. Bump the version to send a new secret.
  client_secret_wo         = var.okta_client_secret
  client_secret_wo_version = 1

  scopes             = "openid email profile groups"
  groups_claim       = ["groups"]
  backchannel_logout = true

  # Optional: outbound token exchange (on-behalf-of tokens for backends and MCP servers). Leave the block out to
  # manage token exchange in the dashboard instead: Terraform then never touches it.
  token_exchange = {
    retain_user_tokens = true
  }
}

# Register these at the identity provider.
output "register_at_okta" {
  value = {
    redirect_uri             = authproxy_identity_provider.okta.redirect_uri
    backchannel_logout_uri   = authproxy_identity_provider.okta.backchannel_logout_uri
    post_logout_redirect_uri = authproxy_identity_provider.okta.post_logout_redirect_uri
  }
}
```

## Behaviour

An organization's OpenID Connect provider (Okta, Entra ID, Keycloak, Auth0, …). The built-ins (`google`, `github`,
`microsoft`) are not resources: attach them to a site with `authproxy_site_identity_provider`.

- **The client secret is write-only** (Terraform 1.11+): it is sent when the provider is created, when
  `client_secret_wo_version` changes, and when `issuer` changes (AuthProxy requires the secret with a new issuer, so it
  is never sent where it wasn't entered for). It is never stored in state or plan, and never read back. Changing only
  the secret's value plans nothing: bump the version. A plan that changes `issuer` without a new version warns that the
  secret goes out with it.
- `issuer` has no trailing slash (AuthProxy strips it; write `https://example.auth0.com`, not `https://example.auth0.com/`).
- Every other setting is managed: scopes, claims (`email_claim`, `name_claim`, `sub_claim`, `groups_claim`),
  `use_userinfo`, `assume_email_verified`, `display_name`, `redirect`, `backchannel_logout`, `rp_logout`, and the ID-JAG
  settings (`id_jag`, `id_jag_issuer`, `id_jag_assume_email_verified`: owners and admins only). A setting removed from
  the configuration goes back to its default, except `display_name` and `redirect`, which keep their current value.
  `display_name` is sent only when the configuration sets it (60 characters at most; a provider created without one
  takes its `name`, up to 100).
- Settings the create doesn't take (logout, `redirect`, ID-JAG) are applied by an update right after it. If AuthProxy
  refuses that update (an ID-JAG setting by a member, an ID-JAG issuer off the issuer's origin), the new provider is
  deleted and the apply fails with nothing in state. Leave the ID-JAG settings to an owner or admin.
- Outputs to register at the IdP: `redirect_uri`, `backchannel_logout_uri`, `post_logout_redirect_uri`. They carry
  AuthProxy's id for the provider, so changing `slug` or `organization` (a replacement) changes them: register the new
  URIs at the IdP.
- Changing `issuer` or `client_id` drops every stored IdP grant (users sign in again).
- A provider still attached to a site can't be deleted (AuthProxy answers `in_use`): detach it first.

### Token exchange

Outbound token exchange (on-behalf-of tokens for backends and MCP servers) is the optional `token_exchange` block:
`retain_user_tokens`, `token_endpoint` (on the issuer's origin), a separate `client_id` with `client_auth`, and its
secret as the write-only `exchange_client_secret_wo` + `exchange_client_secret_wo_version`.

- **Without the block, token exchange is not managed**: nothing is sent, the server's settings never show as drift, and
  removing the block later stops managing it without resetting anything (the plan warns). With the block, the whole
  block is applied on every change.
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

<!-- schema generated by tfplugindocs -->
## Schema

### Required

> **NOTE**: [Write-only arguments](https://developer.hashicorp.com/terraform/language/resources/ephemeral#write-only-arguments) are supported in Terraform 1.11 and later.

- `client_id` (String) The OAuth client id registered at the IdP.
- `client_secret_wo` (String, Sensitive, [Write-only](https://developer.hashicorp.com/terraform/language/resources/ephemeral#write-only-arguments)) The client secret. **Write-only** (Terraform 1.11+): never stored in state. Sent when the provider is created, when `client_secret_wo_version` changes, and when `issuer` changes.
- `issuer` (String) The OIDC issuer (`https://`, no trailing slash). Changing it sends `client_secret_wo` again (AuthProxy requires the secret with a new issuer), drops every stored IdP grant and sends users through sign-in again.
- `name` (String) Name in the dashboard.

### Optional

- `assume_email_verified` (Boolean) Trust emails without `email_verified`. Only for an IdP whose accounts the organization controls.
- `backchannel_logout` (Boolean) End AuthProxy sessions when people sign out at the IdP (register `backchannel_logout_uri` there).
- `client_secret_wo_version` (Number) Change it to send `client_secret_wo` again (a rotation).
- `description` (String) Free text; empty when not set.
- `display_name` (String) The sign-in button's label (60 characters at most); the provider's `name` when created without one. Sent only when set here; removing it from the configuration keeps the current label.
- `email_claim` (String) Claim holding the email (`email`).
- `groups_claim` (List of String) Path of the claim listing the user's groups, for group rules (`["groups"]`).
- `id_jag` (Boolean) Accept Enterprise-Managed Authorization (ID-JAG) grants from this IdP. Owners and admins only.
- `id_jag_assume_email_verified` (Boolean) Trust an ID-JAG's email without `email_verified`. Owners and admins only.
- `id_jag_issuer` (String) The ID-JAG issuer when it isn't the sign-in issuer (an origin on the same host). Owners and admins only.
- `name_claim` (String) Claim holding the display name (`name`).
- `organization` (String) The organization's slug; the provider's `organization` when not set. Changing it replaces the provider, which changes the URIs to register at the IdP.
- `redirect` (String) Which redirect URI the IdP uses: `per_idp` (its own, the default since 2026-12-15) or `shared`. Register the new URI at the IdP before switching. Removing it from the configuration keeps the current one.
- `rp_logout` (Boolean) Signing out of a site also signs out of the IdP (register `post_logout_redirect_uri` there).
- `scopes` (String) Scopes requested, separated by single spaces; must include `openid`. `openid email profile` when not set.
- `slug` (String) Its slug in the organization; made from `name` when not set. `google`, `github` and `microsoft` are reserved. Changing it replaces the provider, which changes the URIs to register at the IdP.
- `sub_claim` (String) Claim holding the stable user id (`sub`).
- `token_exchange` (Attributes) Outbound token exchange with this IdP (on-behalf-of tokens for backends and MCP servers). **Absent: not managed** — whatever AuthProxy has stays as it is, and removing the block later stops managing it without resetting anything. Present: the whole block is applied on every change (an attribute left out goes back to its default). (see [below for nested schema](#nestedatt--token_exchange))
- `use_userinfo` (Boolean) Also read the userinfo endpoint for group and claim rules.

### Read-Only

- `backchannel_logout_uri` (String) The back-channel logout URI to register at the IdP.
- `id` (String) `<organization>/<slug>`, also the import id.
- `identity_provider_id` (String) AuthProxy's internal id.
- `post_logout_redirect_uri` (String) The post-logout redirect URI to register at the IdP.
- `redirect_uri` (String) The redirect URI to register at the IdP.

<a id="nestedatt--token_exchange"></a>
### Nested Schema for `token_exchange`

Optional:

- `client_auth` (String) How the client authenticates at the token endpoint: `client_secret_basic` or `client_secret_post`.
- `client_id` (String) A separate OAuth client for exchanges (the sign-in client when not set). Needs `exchange_client_secret_wo`.
- `exchange_client_secret_wo` (String, Sensitive, [Write-only](https://developer.hashicorp.com/terraform/language/resources/ephemeral#write-only-arguments)) The separate client's secret. **Write-only**: never stored in state. Sent when the block is first applied, when `exchange_client_secret_wo_version` or `client_id` changes, and when `issuer` changes.
- `exchange_client_secret_wo_version` (Number) Change it to send `exchange_client_secret_wo` again (a rotation).
- `retain_user_tokens` (Boolean) Keep users' IdP tokens so backends and MCP servers can exchange them (`idp_token` subjects). Turning it off deletes the stored tokens, and is refused while something exchanges them.
- `token_endpoint` (String) The token endpoint for exchanges, when it isn't the discovered one. On the issuer's origin.

## Import

Import by id, `<organization>/<slug>`:

```shell
# <organization>/<slug>
terraform import authproxy_identity_provider.okta acme/okta
```

Or with an `import` block and the resource identity (Terraform or OpenTofu 1.12 or later):

```terraform
import {
  to = authproxy_identity_provider.okta
  identity = {
    organization = "acme"
    slug         = "okta"
  }
}
```

After an import, state has no `client_secret_wo_version`: the first apply sets it and sends the secret once.

<!-- schema generated by tfplugindocs -->
### Identity Schema

#### Required

- `organization` (String) The organization's slug.
- `slug` (String) The object's slug in the organization.
