# AuthProxy Terraform provider

Manage [AuthProxy](https://authproxy.app) as code: sites, identity providers, access policies, service accounts,
MCP servers, rate-limit policies and their attachments. Apache-2.0.

> **Status: in development.** Not published on the Terraform Registry yet. This first version has the provider,
> sign-in and `authproxy_service_account`; the other resources follow. Design: AuthProxy ADR-067.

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

## Development

Go (the version in `go.mod`; `GOTOOLCHAIN=auto` fetches it). `make test` runs the unit tests and the end-to-end
tests, which drive the real `terraform` binary (when it is on PATH) against a fake AuthProxy API and a fake CLI.
See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
