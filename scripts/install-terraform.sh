#!/bin/sh
# Install a pinned Terraform or OpenTofu for the end-to-end tests (CI, Linux amd64), checked against a pinned SHA-256.
# The sums come from https://releases.hashicorp.com/terraform/<version>/terraform_<version>_SHA256SUMS and
# https://github.com/opentofu/opentofu/releases/download/v<version>/tofu_<version>_SHA256SUMS.
# Without a version: the newest Terraform here. CI runs the tests on the oldest and the newest of both.
set -eu
dest="${1:?usage: install-terraform.sh <dir> [terraform-<version>|tofu-<version>]}"
what="${2:-terraform-1.17.3}"
case "$what" in
  terraform-1.11.0) sha256="069e531fd4651b9b510adbd7e27dd648b88d66d5f369a2059aadbb4baaead1c1" ;;
  terraform-1.17.3) sha256="c020da3e2b9e6ab1484119034bfe4233aa2b1669fc10e2455edded020ccd0510" ;;
  tofu-1.11.0) sha256="c425c2080e3f204a1fe094356777535a34c4bc9fdbca4eccb74cdd25c1ae8a94" ;;
  tofu-1.13.13) sha256="fd5382d25a14f19fd03c6190407bd1e940492b81cbf72c00a6d0743a0eba7068" ;;
  *) echo "install-terraform.sh: no pinned SHA-256 for $what" >&2; exit 2 ;;
esac
name="${what%%-*}"
version="${what#*-}"
case "$name" in
  terraform) url="https://releases.hashicorp.com/terraform/${version}/terraform_${version}_linux_amd64.zip" ;;
  tofu) url="https://github.com/opentofu/opentofu/releases/download/v${version}/tofu_${version}_linux_amd64.zip" ;;
esac
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
curl -fsSL -o "$tmp/tf.zip" "$url"
echo "${sha256}  $tmp/tf.zip" | sha256sum --check --strict
mkdir -p "$dest"
unzip -o -q "$tmp/tf.zip" "$name" -d "$dest"
"$dest/$name" version
