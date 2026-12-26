---
page_title: "authproxy_site Resource - AuthProxy"
subcategory: "Sites"
description: |-
  A site: a <slug>.on.authproxy.app address in front of a backend (or an app served through AuthProxy Tunnel, or a template that needs no backend). Identity providers, access policies, service accounts, MCP servers, registered clients and rate limits are attached with the authproxy_site_* resources. A new site starts with the built-in identity providers in initial_identity_providers and its own <slug>-access access policy (allowing the person who created it); this resource doesn't manage that policy.
---

# authproxy_site (Resource)

A site: a `<slug>.on.authproxy.app` address in front of a backend (or an app served through AuthProxy Tunnel, or a template that needs no backend). Identity providers, access policies, service accounts, MCP servers, registered clients and rate limits are attached with the `authproxy_site_*` resources. A new site starts with the built-in identity providers in `initial_identity_providers` and its own `<slug>-access` access policy (allowing the person who created it); this resource doesn't manage that policy.

## Example Usage

```terraform
resource "authproxy_access_policy" "staff" {
  name  = "Staff"
  rules = { domains = ["example.com"] }
}

# A web app in front of a backend reachable from the internet.
resource "authproxy_site" "admin" {
  slug        = "admin"
  name        = "Admin panel"
  backend_url = "https://admin.internal.example.com"

  session_duration = 28800
  access_requests  = true

  # No sign-in for the health check; /billing needs a second policy as well.
  path_rules = [
    { path = "/health", action = "public" },
    { path = "/billing", action = "restrict", policies = [authproxy_access_policy.staff.slug] },
  ]
}

# An app on a laptop, served through AuthProxy Tunnel (run the connector the dashboard shows).
resource "authproxy_site" "preview" {
  slug   = "preview"
  name   = "Preview"
  tunnel = { local_url_hint = "http://localhost:3000" }
}

# An MCP site from a template: no backend of your own.
resource "authproxy_site" "demo" {
  slug     = "mcp-demo"
  name     = "MCP demo"
  template = "public_mcp"
}

output "admin_url" {
  value = authproxy_site.admin.url
}
```

## Behaviour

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
- `app` and `app_address` not set are left as they are in AuthProxy (the dashboard's choice stays). `app` only records
  which app is behind the site; `app = "none"` forgets it. What the app needs is set by name: its guide in the dashboard
  (or `authproxy sites get-app-integration`) says which `identity_assertion` and `app_address`.
- Tool rules of an MCP site are on `authproxy_site_mcp_server` (`tool_rules`).
- Not here: backend authentication and Code Mode, which AuthProxy checks against the site's attachments: they are
  `authproxy_site_backend_auth` and `authproxy_site_code_mode`. Read only here: `backend_auth_method`, `code_mode`;
  outputs `url`, `subdomain`, `site_id`.
- Destroy deletes the site (confirmed with its name): its configuration, sessions and tokens go.

<!-- schema generated by tfplugindocs -->
## Schema

### Required

- `name` (String) Display name, fixed at creation (AuthProxy has no rename): a change is a plan error, unless the slug or the organization changes too (which replaces the site).
- `slug` (String) The site's slug, also its subdomain. Changing it replaces the site (a new address; everyone signed in is signed out).

### Optional

- `access_requests` (Boolean) People refused by the access policies may ask for access from the 403 page (default false; owners and admins).
- `app` (String) The app behind the site, so that AuthProxy's checks and configuration lines fit it: `gitea`, `grafana`, `metabase`, `n8n`, `open_webui`, `superset`, `uptime_kuma`, a key AuthProxy added since, or `none`. It only records the app: give the site what the app's guide asks for with `identity_assertion` and `app_address`. Web sites on your own backend. Not set: left as it is in AuthProxy.
- `app_address` (String) Which address the app thinks it has: `backend` (its own; right for most apps, and what a new site gets) or `site` (this site's: for an app configured with that address). Not with `tunnel` (use the connector's `--host-header`) or `template`. Not set: left as it is in AuthProxy.
- `attribute_max_age` (Number) How long identity-provider attributes (groups, claims) are trusted before a new sign-in, in seconds (900-604800); not set: AuthProxy's default, 8 hours.
- `backend_url` (String) The backend AuthProxy forwards to, reachable from the internet (a local or private address is refused: use `tunnel`). Required unless `template` or `tunnel` is set.
- `cimd_allowed_hosts` (Set of String) Hosts a Client ID Metadata Document may come from (1-20): exact host names such as `claude.ai`, or `@verified` (AuthProxy's verified clients); not set: any host.
- `cimd_enabled` (Boolean) MCP / API sites: clients may register with a Client ID Metadata Document URL (default true).
- `dcr_enabled` (Boolean) MCP / API sites: Dynamic Client Registration (default true).
- `enabled` (Boolean) Whether the site serves requests (default true).
- `id_jag` (Boolean) MCP / API sites: Enterprise-Managed Authorization (ID-JAG; default false; owners and admins).
- `identity_assertion` (Attributes) The identity assertion to the backend. Not set: left to AuthProxy (`none`, or the template's). (see [below for nested schema](#nestedatt--identity_assertion))
- `initial_identity_providers` (Set of String) The built-in identity providers attached when the site is created (default `google`, `github`). Used at create only; manage them afterwards with `authproxy_site_identity_provider` (which adopts these).
- `mcp_apps` (Boolean) MCP sites: MCP Apps (interactive views of the attached servers; default false; owners and admins).
- `organization` (String) The organization's slug; the provider's `organization` when not set. Changing it replaces the site.
- `path_rules` (Attributes List) Web and api sites: paths that need no sign-in (`public`: health checks, webhooks) or extra access policies (`restrict`), matched on what the backend receives (an api site's base path removed). The whole list (50 at most); not set: none. Rules are checked by AuthProxy when written (reserved paths, `/` as a public prefix). (see [below for nested schema](#nestedatt--path_rules))
- `public_requests_per_minute` (Number) Per-IP limit on public paths, requests per minute (1-10000, default 120).
- `session_duration` (Number) Session length in seconds (default 86400, at most 2592000).
- `session_max_lifetime` (Number) Longest a session lasts in seconds, refreshes included (default 604800, at most 2592000; at least `session_duration`).
- `session_refresh` (Boolean) Whether activity extends the session, up to `session_max_lifetime` (default true).
- `site_type` (String) `web` (people sign in in a browser), `mcp` (an MCP server: OAuth for MCP clients) or `api` (bearer tokens). Not set: `web`, or the template's type.
- `template` (String) Create the site from a template that works with no backend of yours (`sample_app`, `public_mcp`, `openapi_petstore`); it decides the type and the backend. Used at create only: to move the site to your own backend later, remove `template` and set `backend_url` (an in-place change). A later change of `template` changes nothing (a warning says so); change the slug to start over from another template.
- `template_option` (String) The template's option, if it has one (`sample_app`: `web` or `api`). Used at create only.
- `tunnel` (Attributes) Serve the site from an app on your machine or private network through AuthProxy Tunnel (no public URL); run the connector the dashboard shows. Removing it needs `backend_url`. (see [below for nested schema](#nestedatt--tunnel))

### Read-Only

- `backend_auth_method` (String) How AuthProxy authenticates to the backend (read only here).
- `code_mode` (String) The Code Mode policy (read only here).
- `id` (String) `<organization>/<slug>`, also the import id.
- `site_id` (String) AuthProxy's internal id.
- `subdomain` (String) The site's subdomain.
- `url` (String) The site's address.

<a id="nestedatt--identity_assertion"></a>
### Nested Schema for `identity_assertion`

Required:

- `method` (String) `signed_jwt` (a signed JWT per request, checked against the site's JWKS) or `none`.

Optional:

- `algorithm` (String) `ES256` or `RS256`; a change re-keys the site.
- `audience` (String) The JWT's `aud`; the site's URL when not set.
- `header_name` (String) The header carrying the JWT; AuthProxy's default when not set. This and the fields below are for `signed_jwt` only.
- `ttl_seconds` (Number) The JWT's lifetime (30-3600 s).


<a id="nestedatt--path_rules"></a>
### Nested Schema for `path_rules`

Required:

- `action` (String) `public` (no sign-in) or `restrict` (the policies must also allow).
- `path` (String) `/health` = that path and everything under it; `=/` = exactly that path (public only).

Optional:

- `country` (Attributes) Public rules only: only from these countries (ISO codes) (`in`), or not from them (`not_in`); one of the two. (see [below for nested schema](#nestedatt--path_rules--country))
- `ip` (Attributes) Public rules only: only from these networks (CIDRs) (`in`), or not from them (`not_in`); one of the two. (see [below for nested schema](#nestedatt--path_rules--ip))
- `methods` (Set of String) Public: the methods it opens (not set: `GET`; HEAD follows GET). Restrict: not set = every method.
- `policies` (Set of String) Restrict only: access policy slugs that must also allow on this path.

<a id="nestedatt--path_rules--country"></a>
### Nested Schema for `path_rules.country`

Optional:

- `in` (List of String) Only from these countries (ISO codes).
- `not_in` (List of String) Not from these countries (ISO codes).


<a id="nestedatt--path_rules--ip"></a>
### Nested Schema for `path_rules.ip`

Optional:

- `in` (List of String) Only from these networks (CIDRs).
- `not_in` (List of String) Not from these networks (CIDRs).



<a id="nestedatt--tunnel"></a>
### Nested Schema for `tunnel`

Optional:

- `local_url_hint` (String) Where the app runs on your machine, e.g. `http://localhost:3000` (display only).

## Import

Import by id, `<organization>/<slug>`:

```shell
# <organization>/<slug>
terraform import authproxy_site.admin acme/admin
```

Or with an `import` block and the resource identity (Terraform or OpenTofu 1.12 or later):

```terraform
import {
  to = authproxy_site.admin
  identity = {
    organization = "acme"
    slug         = "admin"
  }
}
```

<!-- schema generated by tfplugindocs -->
### Identity Schema

#### Required

- `organization` (String) The organization's slug.
- `slug` (String) The object's slug in the organization.
