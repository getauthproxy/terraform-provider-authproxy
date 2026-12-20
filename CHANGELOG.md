# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Data sources: `authproxy_site` and one per entity (`authproxy_service_account`, `_identity_provider`,
  `_access_policy`, `_rate_limit_policy`, `_mcp_server`, `_registered_client`), read by slug through the resource's own
  read (never a secret: write-only arguments, their versions and create-only values are left out); `authproxy_organization`
  and `authproxy_workload_identity_presets`. A missing slug is an error naming the organization.
- A configure-time check of AuthProxy's operation index: a missing operation (`required-operations.json`) stops the
  plan before any read or write, naming it. `AUTHPROXY_TF_CONTRACT_RECORD` records each call's path and field names (never a
  body or query value) for AuthProxy's contract snapshot.
- `authproxy_site`: backend URL, template or AuthProxy Tunnel; type, sessions, client registration, identity
  assertion, MCP Apps, ID-JAG, access requests, enabled; only the changed settings written, the type first; a rename is a
  plan error; import by id or identity; path rules (and tool rules on `authproxy_site_mcp_server`).
- `authproxy_site_backend_auth` (`none`, `shared_secret` with `header_name` and `rotate_version`, `token_exchange`; the
  minted secret never stored; create and import never rotate, a later `rotate_version` change does, with a plan warning)
  and `authproxy_site_code_mode`: one per site, create adopts, destroy puts `none` / `off` back (a warning when that
  leaves a backend without its credential); AuthProxy's refusals say which attachment to depend on; import by id or identity.
- The provider: sign-in through the AuthProxy CLI (`authproxy auth print-access-token`, CLI 0.5.0+), with
  `organization`, `environment`, `profile` and `cli_path`; no token argument.
- `authproxy_service_account`: create, read, update, delete, import by id (`<organization>/<slug>`) or identity;
  plan-time checks of the values AuthProxy would normalise; a change of organization replaces it.
- `authproxy_identity_provider`: generic OIDC providers, with the client secret as a write-only argument
  (`client_secret_wo` + `client_secret_wo_version`), never in state; import by id or identity.
  `display_name` is sent only when set; a refused follow-up update deletes the new provider instead of leaving it tainted;
  a plan that changes `issuer` warns that the secret goes out with it.
- `authproxy_rate_limit_policy`: minute / hour / day / week / month limits, at least one; import by id or identity.
- `authproxy_mcp_server`: MCP servers and OpenAPI APIs (inline or fetched spec), every outbound auth type with the
  credential write-only (`token_wo` + `token_wo_version`), token exchange and user connection blocks, identity headers
  and the signed identity JWT, AuthProxy Tunnel upstreams; the credential and identity never follow a URL to another
  host unannounced; import by id or identity.
- The seven site attachments (`authproxy_site_identity_provider`, `_access_policy`, `_service_account`, `_mcp_server`,
  `_registered_client`, `_rate_limit_policy`, `_tool_rate_limit_policy`): `<organization>/<site>/<key>` ids, settings
  changed in place by attaching again, no `position` (order is display only: set it in the dashboard), a detach
  outside Terraform re-attached, the last identity
  provider of a web site left in place on destroy; import by id or identity.
- `authproxy_registered_client`: public and confidential OAuth clients (redirect URIs, grants), the generated secret
  never stored; a type change replaces the client; import by id or identity.
- `authproxy_identity_provider.token_exchange`: outbound token exchange settings, with the exchange client's secret
  write-only; an absent block is never sent and never reset.
- `authproxy_access_policy`: allow and deny rules with every condition of access rules v2 (string claim values only);
  policies this version can't express are refused, never rewritten.
- GET, PATCH and DELETE are retried on 429 and 503 (Retry-After honoured, three times at most); POST never is.
