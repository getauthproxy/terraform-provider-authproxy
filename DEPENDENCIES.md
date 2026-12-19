# Dependencies

Every direct Go dependency, with its reason. Keep this list short: the standard library first, our own small code
second, a module only for a large job we would do worse. Indirect modules come from these and are pinned by
`go.sum`.

| Module | Version | Why | Alternatives weighed |
|---|---|---|---|
| `github.com/hashicorp/terraform-plugin-framework` | v1.19.0 | The provider SDK: Terraform's plugin protocol (gRPC), schemas, plans, state, write-only arguments, resource identity. | The protocol by hand (thousands of lines of gRPC and type conversion); the older SDKv2 (no write-only arguments or identity). |

Pulled in by the framework, not imported directly: `terraform-plugin-go` (the protocol types), `terraform-plugin-log`,
`go-plugin`, gRPC and protobuf.

Not used, on purpose:
- `terraform-plugin-testing`: the end-to-end tests run the real `terraform` binary with `os/exec` and a fake API on
  `net/http/httptest`, which needs no extra module.
- An HTTP or retry library: `net/http`, one retry on 401.
- An OpenAPI-generated client: resources are few, and their API shapes are checked by the tests.

Toolchain: `go` and `toolchain` in `go.mod`. CI uses `GOTOOLCHAIN=auto`, which fetches that exact toolchain.
Terraform for the end-to-end tests: `scripts/install-terraform.sh` (version and SHA-256 pinned).
