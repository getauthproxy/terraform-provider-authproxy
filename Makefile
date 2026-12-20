# terraform-provider-authproxy: build and test helpers.

.PHONY: build test test-unit fmt fmt-check vet tidy-check check install-dev docs docs-check

# tfplugindocs is a tool run at a pinned version, not a module dependency: nothing of it is in the provider's build.
TFPLUGINDOCS = go run github.com/hashicorp/terraform-plugin-docs/cmd/tfplugindocs@v0.25.0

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
