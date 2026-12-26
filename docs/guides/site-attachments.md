---
page_title: "Site attachments"
subcategory: ""
description: |-
  How the authproxy_site_* attachment resources attach organization entities to a site: ids, replacement, order, adoption and permissions.
---

# Site attachments

`authproxy_site_identity_provider`, `authproxy_site_access_policy`, `authproxy_site_service_account`,
`authproxy_site_mcp_server`, `authproxy_site_registered_client`, `authproxy_site_rate_limit_policy` (per scope) and
`authproxy_site_tool_rate_limit_policy` (per tool rule) attach an organization entity to a site.

```terraform
resource "authproxy_site" "agents" {
  slug        = "agents"
  name        = "Agents"
  site_type   = "mcp"
  backend_url = "https://agents.example.com/mcp"
}

resource "authproxy_mcp_server" "wiki" {
  name = "Wiki"
  url  = "https://wiki.example.com/mcp"
}

resource "authproxy_site_mcp_server" "wiki" {
  site       = authproxy_site.agents.slug
  mcp_server = authproxy_mcp_server.wiki.slug
  namespace  = "wiki"
}

resource "authproxy_rate_limit_policy" "tools" {
  name                = "Wiki tools"
  requests_per_minute = 30
}

# Every tool of the wiki namespace; the namespace comes from the attachment, so it is attached first.
resource "authproxy_site_tool_rate_limit_policy" "wiki" {
  site   = authproxy_site.agents.slug
  tool   = "${authproxy_site_mcp_server.wiki.namespace}__*"
  policy = authproxy_rate_limit_policy.tools.slug
}
```

- Id and import: `<organization>/<site>/<key>` (the entity's slug, the scope, or the tool rule), or an identity block.
- Changing the site or the key replaces the attachment; its settings (`policy`, the MCP `namespace`, `enabled` and
  overrides) change in place by attaching again. Detached outside Terraform: the next plan attaches it again.
- **Order is display only** (the sign-in buttons, the lists in the dashboard; it never changes who gets in) and is not
  managed by Terraform: a new attachment goes last, existing ones keep their place, and a reorder in the dashboard is no
  change. Set the order in the dashboard.
- A create never takes over an attachment made outside Terraform (attaching again would overwrite its settings): it fails
  and names the `terraform import` command. Exception: the built-in identity providers a new site starts with are adopted.
- A web site keeps at least one identity provider: destroying the last one removes it from state with a warning and it
  stays on the site. To replace a site's only provider, use `lifecycle { create_before_destroy = true }`, or the old one
  stays beside the new one.
- **Detaching an identity provider can end for good the sessions and tokens of everyone who signed in with it on that site.**
  So a plan that detaches one and attaches it again is refused:
  - Renamed the resource, or changed its `for_each` key: add a `moved` block. Nothing is sent then.
  - A list with `count`, where taking one out shifts the others: change to `for_each`, with a `moved` block from each index to
    its key.
  - Don't use `-replace` or `replace_triggered_by` on an attachment; `terraform untaint` undoes a taint. After replacing a whole
    site, apply once more: the new site starts with its default identity providers, and the second apply attaches the others.
  - `terraform destroy` after such a change: add `-refresh=false`.

  Terraform doesn't show the provider every case. These still detach and attach: resources on different provider aliases, a
  plan with `-target` that leaves the other resource out, a taint with `-refresh=false`, and a provider's slug that is known
  only during the apply (write `slug` out). Look for "destroyed" next to an identity provider in the plan.
- `-replace` (or a taint) of another attachment that has `create_before_destroy` fails as "Already attached": replace it
  without `create_before_destroy`.
- The provider attaches and detaches one at a time per site. The lock is per provider process: two provider aliases on
  one organization don't share it (AuthProxy is race-safe anyway).
- Permissions: every attach and detach needs `dashboard:write` and the `sites:edit` permission (owners, admins,
  members); a viewer's plan works, its apply is refused.
- AuthProxy's own site rules apply at apply time: service accounts, registered clients and rate limits on MCP / API
  sites, MCP servers on MCP sites, tool limits on a federated MCP site with that namespace.
- Settings AuthProxy checks against the attachments (backend authentication with token exchange, Code Mode) are their
  own resources, `authproxy_site_backend_auth` and `authproxy_site_code_mode`: they depend on the attachments they need.
