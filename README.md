# AuthProxy Terraform provider

Manage [AuthProxy](https://authproxy.app) as code: sites, identity providers, access policies, service accounts,
MCP servers, rate-limit policies and their attachments. Apache-2.0.

> **Status: released.** It is on the Terraform Registry as
> [`getauthproxy/authproxy`](https://registry.terraform.io/providers/getauthproxy/authproxy/latest). Changes are listed
> in [CHANGELOG.md](CHANGELOG.md).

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
environment and profile explicitly: `environment` and `profile` in the provider block, else `AUTHPROXY_ENV` /
`AUTHPROXY_PROFILE` from your shell, else `prod` / `default`; the resolved values are passed to the CLI as arguments
(`--staging`, `--profile`; the CLI doesn't read those variables itself here), and a token for another environment or
profile is refused. The CLI refreshes the token under a lock and stays the only program that reads or writes its
credentials file. A plan needs a read sign-in; an apply needs a write one (`authproxy login` without `--read-only`).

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

Terraform or OpenTofu 1.11 or later: the tests run on the oldest and the newest of both. (Terraform 1.11.0
itself fails on a variable that is both `sensitive` and `ephemeral`; 1.11.1 fixed it.)

`terraform init` installs the provider from the Terraform Registry. **With OpenTofu, install it by hand for now**: the
provider isn't on the OpenTofu Registry yet, so `tofu init` alone doesn't find it. On Linux or macOS:

1. From the [releases](https://github.com/getauthproxy/terraform-provider-authproxy/releases), download the zip for your
   platform and `SHA256SUMS`, and compare the checksum. Don't unpack the zip.
2. Put it where OpenTofu looks for local providers, then run `tofu init`:

   ```sh
   dir=~/.terraform.d/plugins/registry.opentofu.org/getauthproxy/authproxy
   mkdir -p "$dir" && mv terraform-provider-authproxy_*.zip "$dir"/
   ```

While that folder exists, OpenTofu uses only the versions in it: remove it once the provider is on the OpenTofu Registry.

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

## Documentation

The reference, generated from the provider's schemas and [examples](examples/), is in [docs/](docs/index.md) and on the
[Terraform Registry](https://registry.terraform.io/providers/getauthproxy/authproxy/latest/docs): every argument, the behaviour notes (what is written when, what stays out
of state, what a destroy does) and import.

| Resources | |
|---|---|
| [`authproxy_site`](docs/resources/site.md) | A site: backend URL, template or AuthProxy Tunnel; type, sessions, path rules. |
| [`authproxy_site_backend_auth`](docs/resources/site_backend_auth.md) | How AuthProxy authenticates to a site's backend. |
| [`authproxy_site_code_mode`](docs/resources/site_code_mode.md) | Code Mode on a federated MCP site. |
| [`authproxy_identity_provider`](docs/resources/identity_provider.md) | An organization OpenID Connect provider, with token exchange. |
| [`authproxy_access_policy`](docs/resources/access_policy.md) | An allow or deny rule. |
| [`authproxy_service_account`](docs/resources/service_account.md) | A service account (tokens stay out of Terraform). |
| [`authproxy_mcp_server`](docs/resources/mcp_server.md) | An MCP server or a REST API from its OpenAPI spec. |
| [`authproxy_registered_client`](docs/resources/registered_client.md) | A registered OAuth client. |
| [`authproxy_rate_limit_policy`](docs/resources/rate_limit_policy.md) | Minute to month request limits. |
| [Site attachments](docs/guides/site-attachments.md) | `authproxy_site_identity_provider`, `_access_policy`, `_service_account`, `_mcp_server` (with tool rules), `_registered_client`, `_rate_limit_policy`, `_tool_rate_limit_policy`. |

Data sources: [`authproxy_site`](docs/data-sources/site.md) and one per entity (read by slug, never a secret),
[`authproxy_organization`](docs/data-sources/organization.md),
[`authproxy_workload_identity_presets`](docs/data-sources/workload_identity_presets.md).

## Development

Go (the version in `go.mod`; `GOTOOLCHAIN=auto` fetches it). `make test` runs the unit tests and the end-to-end
tests, which drive the real `terraform` binary (when it is on PATH) against a fake AuthProxy API and a fake CLI;
`make docs` regenerates `docs/`. See [CONTRIBUTING.md](CONTRIBUTING.md).

`internal/provider/required-operations.json` lists every registry operation the provider calls. With
`AUTHPROXY_TF_CONTRACT_RECORD=<file>` the provider appends, per call, the field names it sent and decoded (no body or
query value; the concrete path, so the organization's and objects' slugs). AuthProxy's contract run turns them into a
snapshot of the API surface the provider uses, so that AuthProxy's own tests fail when it removes or renames anything a
released provider calls, and checks that this list equals the operations the end-to-end tests call.

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
