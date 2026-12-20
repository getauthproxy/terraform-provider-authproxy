# terraform-provider-authproxy: build and test helpers.

.PHONY: build test test-unit fmt fmt-check vet tidy-check check install-dev docs docs-check test-release-scripts release-check release-snapshot release

# Tools run at a pinned version through Go's module proxy and checksum database: not module dependencies (nothing of
# them is in the provider's build) and, for GoReleaser, not a third-party GitHub Action. release.yml and CI use these.
TFPLUGINDOCS = go run github.com/hashicorp/terraform-plugin-docs/cmd/tfplugindocs@v0.25.0
GORELEASER = go run github.com/goreleaser/goreleaser/v2@v2.20.4

# The release binaries are built with go.mod's `toolchain` (.goreleaser.yml reads it), not with the Go that GoReleaser
# itself switches to; scripts/check-release-artifacts.sh checks it.
RELEASE_GOTOOLCHAIN := $(shell sed -n 's/^toolchain //p' go.mod)
export RELEASE_GOTOOLCHAIN

## Build the provider binary in this directory.
build:
	go build -trimpath -o terraform-provider-authproxy .

## Unit and end-to-end tests (the end-to-end tests need `terraform` on PATH; they skip otherwise).
test:
	go test -count=1 ./...

## Unit tests only.
test-unit:
	go test -count=1 -short ./...

# The examples need terraform on PATH; without it they are skipped with a note (CI's docs job always checks them).
fmt:
	gofmt -w .
	@if command -v terraform >/dev/null 2>&1; then terraform fmt -recursive examples; else echo "terraform not on PATH: examples/ not formatted"; fi

fmt-check:
	@test -z "$$(gofmt -l .)" || (gofmt -l .; exit 1)
	@if command -v terraform >/dev/null 2>&1; then terraform fmt -recursive -check examples; else echo "terraform not on PATH: examples/ not checked"; fi

vet:
	go vet ./...

tidy-check:
	go mod tidy && git diff --exit-code -- go.mod go.sum

## Generate docs/ (the Terraform Registry's pages) from the schemas, templates/ and examples/. Needs terraform on PATH.
docs:
	$(TFPLUGINDOCS) generate --provider-name authproxy --rendered-provider-name AuthProxy
	$(TFPLUGINDOCS) validate --provider-name authproxy

## Fails when docs/ isn't what `make docs` generates (CI).
docs-check: docs
	git diff --exit-code -- docs/
	@test -z "$$(git status --porcelain -- docs/)" || (git status --porcelain -- docs/; echo "docs/: untracked files, run make docs and commit"; exit 1)

## What CI runs (except govulncheck, the docs check and the cross builds).
check: fmt-check vet tidy-check test

## The release PR, tag and upload scripts against a throwaway repository and a fake gh (needs jq, python3).
test-release-scripts:
	scripts/test-release-scripts.sh

## Validate .goreleaser.yml.
release-check:
	$(GORELEASER) check

## The release build without signing or publishing (CI's dry run), then the artifact checks.
release-snapshot:
	$(GORELEASER) release --snapshot --clean --skip=sign,publish
	scripts/check-release-artifacts.sh dist

## The signed release: build and sign, check everything (signature, toolchain, install), then upload exactly that to a
## draft GitHub release, check it and publish it. Only from .github/workflows/release.yml on a v* tag.
release:
	@test "$${GITHUB_ACTIONS:-}" = true || (echo "make release runs only in the release workflow (push a v* tag)"; exit 1)
	$(GORELEASER) release --clean --skip=publish
	REQUIRE_SIGNATURE=1 scripts/check-release-artifacts.sh dist
	scripts/upload-release.sh dist
