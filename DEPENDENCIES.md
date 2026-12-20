# Dependencies

Every direct Go dependency, with its reason. Keep this list short: the standard library first, our own small code
second, a module only for a large job we would do worse. Indirect modules come from these and are pinned by
`go.sum`.

| Module | Version | Why | Alternatives weighed |
|---|---|---|---|
| `github.com/hashicorp/terraform-plugin-framework` | v1.19.0 | The provider SDK: Terraform's plugin protocol (gRPC), schemas, plans, state, write-only arguments, resource identity. | The protocol by hand (thousands of lines of gRPC and type conversion); the older SDKv2 (no write-only arguments or identity). |
| `github.com/hashicorp/terraform-plugin-go` | v0.31.0 | The framework's own protocol types, at the version the framework requires: the data sources import `tftypes` to project a resource's state value onto the data source's type (`projectValue`); the framework doesn't re-export it. Nothing new in the build. | Converting through the framework's `attr.Value` types (a second walk per attribute kind, no gain). |

Pulled in by the framework, not imported directly: `terraform-plugin-log`, `go-plugin`, gRPC and protobuf.

Indirect modules raised above the framework's choice (an `// indirect` require in `go.mod`), each with its reason:

| Module | Version | Why |
|---|---|---|
| `golang.org/x/net` | v0.64.0 | govulncheck: GO-2026-6611, -6612, -6617, -7051, -7052 in v0.48.0 (the framework's gRPC stack), reachable from the provider. Raising it also raised `golang.org/x/sys` and `golang.org/x/text`. Drop the line once the framework requires a fixed version. |
| `google.golang.org/grpc` | v1.86.0 | govulncheck: GO-2026-4762, -6061, -6348, -6443 in v1.79.2 (-6443 is fixed on the 1.83 line only from v1.83.2; v1.86.0 is the latest) (the framework's plugin protocol). Raised `google.golang.org/genproto/googleapis/rpc` with it. Drop the line once the framework requires a fixed version. |

Not used, on purpose:
- `terraform-plugin-testing`: the end-to-end tests run the real `terraform` binary with `os/exec` and a fake API on
  `net/http/httptest`, which needs no extra module.
- An HTTP or retry library: `net/http`, one retry on 401.
- An OpenAPI-generated client: resources are few, and their API shapes are checked by the tests.

Tools, run with `go run <module>@<version>` at a version pinned in the Makefile or CI (not in `go.mod`, nothing of
them in the provider's build; each comes through Go's module proxy and checksum database). Renovate bumps them through
the regex manager in `renovate.json`.

| Tool | Version | Where | Why |
|---|---|---|---|
| `golang.org/x/vuln/cmd/govulncheck` | v1.1.4 | CI | Known vulnerabilities in the code paths the provider reaches. |
| `github.com/hashicorp/terraform-plugin-docs/cmd/tfplugindocs` | v0.25.0 | `make docs`, `make docs-check` (CI) | Generates `docs/`, the Terraform Registry's pages, from the schemas, `templates/` and `examples/`: HashiCorp's own generator, which the registry's layout follows. |
| `github.com/goreleaser/goreleaser/v2` | v2.20.4 | `make release-snapshot` (CI), `make release` (`release.yml`) | The release build, checksums and signing the Terraform Registry expects; run this way rather than as a third-party GitHub Action. |

Toolchain: `go` and `toolchain` in `go.mod`. CI uses `GOTOOLCHAIN=auto`, which fetches that exact toolchain.
Terraform for the end-to-end tests: `scripts/install-terraform.sh` (version and SHA-256 pinned).
