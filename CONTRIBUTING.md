# Contributing to terraform-provider-authproxy

Thanks for your interest. The organization-wide rules (Conventional Commit pull request titles, squash merges, the
Code of Conduct, licensing of contributions, security reports) are in
[getauthproxy/.github](https://github.com/getauthproxy/.github/blob/main/CONTRIBUTING.md). This file covers this
repository.

## Ground rules

- **As few dependencies as possible.** The provider is built on HashiCorp's `terraform-plugin-framework` and nothing
  else directly; the HTTP client, the sign-in and the tests use the Go standard library. A new direct dependency
  needs a row in [DEPENDENCIES.md](DEPENDENCIES.md) with its reason, and is discussed in an issue first.
- **No credential of our own.** The provider never takes a token from configuration or the environment, and never
  reads or writes the CLI's credentials file: it asks `authproxy auth print-access-token`. Tokens are never logged,
  put in state or in a diagnostic.
- **No secret in state.** A secret the user supplies is a write-only argument (Terraform 1.11+); a credential
  AuthProxy generates (service-account tokens, tunnel keys) is not a resource.
- **Every behaviour has a test that fails without it.** Resources are tested end to end with the real `terraform`
  binary, against the fake API in `internal/provider/fake_api_test.go` by default, and against the real AuthProxy
  dashboard in contract mode (below). A test that needs a state the API can't produce calls `skipInContract`.
- **The API is AuthProxy's route registry.** Resources follow the `x-resources` section of
  `https://authproxy.app/openapi.json` (operation ids, keys, immutable fields).

## Development

```sh
make check     # gofmt, go vet, go mod tidy, tests (end-to-end when terraform is on PATH)
make build     # ./terraform-provider-authproxy
```

To try a local build, point Terraform at it with `dev_overrides` in a CLI config file:

```hcl
provider_installation {
  dev_overrides { "registry.terraform.io/getauthproxy/authproxy" = "/path/to/this/repo" }
  direct {}
}
```

## Contract mode

The fake API is quick but can drift from the server. The same end-to-end tests run against a real AuthProxy
dashboard when `AUTHPROXY_CONTRACT_URL` is set:

```sh
AUTHPROXY_CONTRACT_URL=http://localhost:8788 AUTHPROXY_CONTRACT_ORG=e2e go test -count=1 -run EndToEnd ./internal/provider/
```

The URL must be a local dashboard (loopback only) that acts as its dev user (`LOCAL_DEV=true`): the harness signs in
with a fake CLI and passes the signed-in scope as `X-Auth-Scope`, as AuthProxy's edge does. Every test destroys what
it made, then deletes what the server created for the provider and its prerequisites. Because of that cleanup, a test
refuses to start when the organization already holds service accounts, identity providers or other entities the
provider manages: use a fresh D1 (as `make test-terraform-provider` does), never your dev database. In the AuthProxy monorepo, `make test-terraform-provider` builds the dashboard,
starts it on a fresh local D1, and runs this mode against the provider ref pinned in
`packages/dashboard/tests/terraform-provider.ref` (or `TERRAFORM_PROVIDER_DIR`, a local checkout).

## Releases

Not set up yet. The first release adds GoReleaser, a GPG signing key and the Terraform Registry entry.
