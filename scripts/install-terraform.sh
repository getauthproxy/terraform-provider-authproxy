#!/bin/sh
# Install a pinned Terraform for the end-to-end tests (CI, Linux amd64), checked against a pinned SHA-256.
# The sums come from https://releases.hashicorp.com/terraform/<version>/terraform_<version>_SHA256SUMS.
set -eu
version="1.17.3"
sha256="c020da3e2b9e6ab1484119034bfe4233aa2b1669fc10e2455edded020ccd0510"
dest="${1:?usage: install-terraform.sh <dir>}"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
curl -fsSL -o "$tmp/tf.zip" "https://releases.hashicorp.com/terraform/${version}/terraform_${version}_linux_amd64.zip"
echo "${sha256}  $tmp/tf.zip" | sha256sum --check --strict
mkdir -p "$dest"
unzip -o -q "$tmp/tf.zip" terraform -d "$dest"
"$dest/terraform" version
