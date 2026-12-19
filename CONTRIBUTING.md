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
  binary against the fake API in `internal/provider/e2e_test.go`.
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

## Releases

Not set up yet. The first release adds GoReleaser, a GPG signing key and the Terraform Registry entry.
