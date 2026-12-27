---
page_title: "AuthProxy Provider"
description: |-
  Manage AuthProxy sites, identity providers, access policies, service accounts, MCP servers, rate limits and their attachments as code.
---

# AuthProxy Provider

Manage [AuthProxy](https://authproxy.app) as code: sites, identity providers, access policies, service accounts, MCP
servers and REST APIs, registered OAuth clients, rate-limit policies, and their attachments to sites.

## Sign-in: no token to configure

The provider has no token argument and reads no token variable. You sign in once with the
[AuthProxy CLI](https://github.com/getauthproxy/cli) (device code, in your browser), and the provider asks the CLI
for a fresh access token on each run, the way the Google provider uses `gcloud`:

```sh
brew install getauthproxy/tap/authproxy   # or see the CLI's README
authproxy login                            # --staging, --profile <name> as needed
terraform plan
```

- The provider runs `authproxy auth print-access-token --format json` (CLI 0.5.0 or later), always naming the
  environment and profile explicitly: `environment` and `profile` in the provider block, else `AUTHPROXY_ENV` /
  `AUTHPROXY_PROFILE` from your shell, else `prod` / `default`. The resolved values are passed to the CLI as
  arguments (`--staging`, `--profile`; the CLI doesn't read those variables itself here), and a token for another
  environment or profile is refused.
- The CLI refreshes the token under a lock and stays the only program that reads or writes its credentials file.
- A plan needs a read sign-in; an apply needs a write one (`authproxy login` without `--read-only`). What you can change
  is what your role allows in the dashboard.
- There is **no non-interactive sign-in yet**: an unattended CI pipeline can't use this version. Machine and CI access
  (workload identity, no stored secret) comes in a later release.

## Example Usage

```terraform
terraform {
  required_version = ">= 1.11"
  required_providers {
    authproxy = {
      source = "getauthproxy/authproxy"
    }
  }
}

# Sign in first with the AuthProxy CLI: `authproxy login` (add --staging or --profile <name> to match below).
# The provider has no token argument: it asks the CLI for an access token on each run.
provider "authproxy" {
  organization = "acme" # or AUTHPROXY_ORGANIZATION; each resource can override it
  # environment = "staging"            # prod (default) or staging; or AUTHPROXY_ENV
  # profile     = "work"               # a CLI sign-in (`authproxy login --profile work`); or AUTHPROXY_PROFILE
  # cli_path    = "/opt/bin/authproxy" # or AUTHPROXY_CLI, when it isn't `authproxy` on your PATH
}
```

Terraform or OpenTofu 1.11 or later (write-only arguments keep secrets out of state). Importing with an `identity` block
needs 1.12. Terraform 1.11.0 itself fails on a variable that is both `sensitive` and `ephemeral`, as in the examples:
use 1.11.1 or later.

With OpenTofu, `tofu init` finds the provider only once it is listed on the OpenTofu Registry. Until then, install it from
the release files, as the [README](https://github.com/getauthproxy/terraform-provider-authproxy#configuration) shows.

## Secrets stay out of state

- A secret you give (an identity provider's client secret, an MCP server's token) is a write-only argument
  (`*_wo`, with a `*_wo_version` counter you bump to send a new value): never stored in state or plan.
- A secret AuthProxy generates (a site's origin secret, a confidential client's secret, service-account tokens) is
  never read into state: read or rotate it in the dashboard or with the CLI (each resource's page says how).

## Changes made outside Terraform

Every plan reads AuthProxy first and shows what an apply would change back. A change somebody makes **after** that (in
the dashboard, with the CLI, in another run) is never undone unseen: the update stops with "it changed meanwhile" and
says whether some of the resource's settings were already written (a site takes several writes; the state has them). The
next `terraform plan` shows the change. Keep it by putting it in the configuration, or apply the new plan to change it
back.

- Entities and rule lists name the version they were read at, and AuthProxy refuses the write if it is an older one.
- A site's own settings, attachments and rate-limit policies are read again right before the write and compared.
- `-refresh=false` and saved plan files keep the version of their own refresh, so they stop too.
- A state from provider 0.2.0 or older gets its versions from the refresh of any plan; with `-refresh=false`, its updates
  stop and ask for one.
- Creating `authproxy_site_backend_auth` or `authproxy_site_code_mode` sets what the site has to your configuration.
- A `terraform destroy` deletes what it planned to delete, changed meanwhile or not.

## Compatibility check

At configure time the provider reads AuthProxy's operation index (`GET /api/_manifest?index=true`): when AuthProxy
lacks an operation this provider version calls, the plan stops before anything is read or written, naming the
operations (upgrade the provider when AuthProxy renamed them; pin an earlier version against an older AuthProxy).

## What the provider sends

The provider has no telemetry: no analytics service, no usage pings, no identifier of its own. Besides the API calls
your configuration needs, the only thing it tells AuthProxy about itself is its `User-Agent` header:

```
terraform-provider-authproxy/0.2.0 terraform/1.14.3 (linux-amd64; ci; agent)
```

- `terraform-provider-authproxy/<version> terraform/<version>`: always sent (AuthProxy's firewall refuses requests
  without a real User-Agent, and the versions tell AuthProxy which releases are still in use).
- `<os>-<arch>`: the platform the provider binary was built for (`linux-amd64`, `darwin-arm64`, …).
- `ci`: present when `CI` or `TF_IN_AUTOMATION` is set (to anything but empty, `0` or `false`).
- `agent`: present when Terraform runs under an AI coding agent, detected from the environment variables those agents
  set for the commands they run (`AI_AGENT`, `CLAUDECODE`, `CLAUDE_CODE`, `CURSOR_AGENT`, `CODEX_SANDBOX`,
  `GEMINI_CLI`, `AUGMENT_AGENT`, `OPENCODE_CLIENT`).
- `TF_APPEND_USER_AGENT`: Terraform's convention for a suffix of your own; appended as is when set.

AuthProxy reads it into its product analytics as a closed set of values (the tool, its `major.minor` version, the
platform, `ci`, `agent`), never as the raw header; the [privacy policy](https://authproxy.app/privacy) covers it. Set
`DO_NOT_TRACK=1` (any value but empty, `0` or `false`) to drop the parenthesised part. The AuthProxy CLI the provider
signs in with sends its own User-Agent, described in [its README](https://github.com/getauthproxy/cli#what-the-cli-sends).

<!-- schema generated by tfplugindocs -->
## Schema

### Optional

- `cli_path` (String) The AuthProxy CLI to run, when it isn't `authproxy` on your PATH. Also `AUTHPROXY_CLI`.
- `environment` (String) `prod` (default) or `staging`. Also `AUTHPROXY_ENV`, as for the CLI.
- `organization` (String) The organization's slug, the default for every resource. Also `AUTHPROXY_ORGANIZATION`.
- `profile` (String) The CLI sign-in to use (`authproxy login --profile <name>`); `default` otherwise. Also `AUTHPROXY_PROFILE`.
