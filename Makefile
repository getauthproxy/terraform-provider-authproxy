# terraform-provider-authproxy: build and test helpers.

.PHONY: build test test-unit fmt fmt-check vet tidy-check check install-dev

## Build the provider binary in this directory.
build:
	go build -trimpath -o terraform-provider-authproxy .

## Unit and end-to-end tests (the end-to-end tests need `terraform` on PATH; they skip otherwise).
test:
	go test -count=1 ./...

## Unit tests only.
test-unit:
	go test -count=1 -short ./...

fmt:
	gofmt -w .

fmt-check:
	@test -z "$$(gofmt -l .)" || (gofmt -l .; exit 1)

vet:
	go vet ./...

tidy-check:
	go mod tidy && git diff --exit-code -- go.mod go.sum

## What CI runs (except govulncheck and the cross builds).
check: fmt-check vet tidy-check test
