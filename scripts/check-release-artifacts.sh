#!/usr/bin/env bash
# Checks what GoReleaser left in dist/ against what the Terraform Registry reads from a release
# (https://developer.hashicorp.com/terraform/registry/providers/publishing), then installs the linux_amd64 zip from a
# filesystem mirror with the real terraform and reads its schema. Run after `make release-snapshot` (CI's dry run) or
# a signed build (REQUIRE_SIGNATURE=1: the signature must be there). Usage: scripts/check-release-artifacts.sh [dist]
set -euo pipefail

dist="$(cd "${1:-dist}" && pwd)"
project="terraform-provider-authproxy"
platforms="darwin_amd64 darwin_arm64 freebsd_amd64 freebsd_arm64 linux_amd64 linux_arm64 windows_amd64 windows_arm64"

fail() { echo "check-release-artifacts: $*" >&2; exit 1; }

version="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["version"])' "$dist/metadata.json")"
[ -n "$version" ] || fail "no version in $dist/metadata.json"
echo "version $version"

# One zip per platform, named <project>_<version>_<os>_<arch>.zip, holding only the binary <project>_v<version>.
expected_zips=""
for p in $platforms; do
  zip="${project}_${version}_${p}.zip"
  expected_zips="$expected_zips $zip"
  [ -f "$dist/$zip" ] || fail "missing $zip"
  bin="${project}_v${version}"
  case "$p" in windows_*) bin="$bin.exe" ;; esac
  listing="$(python3 -c 'import sys,zipfile; print("\n".join(zipfile.ZipFile(sys.argv[1]).namelist()))' "$dist/$zip")"
  [ "$listing" = "$bin" ] || fail "$zip holds [$listing], want only $bin"
done
extra="$(cd "$dist" && ls -1 ./*.zip | sed 's|^\./||' | grep -vxF -f <(printf '%s\n' $expected_zips) || true)"
[ -z "$extra" ] || fail "unexpected archives: $extra"

# The manifest: plugin protocol 6.0 (the provider serves protocol 6).
manifest="terraform-registry-manifest.json"
python3 - "$manifest" <<'PY' || fail "$manifest must be {\"version\": 1, \"metadata\": {\"protocol_versions\": [\"6.0\"]}}"
import json, sys
m = json.load(open(sys.argv[1]))
assert m == {"version": 1, "metadata": {"protocol_versions": ["6.0"]}}, m
PY

# SHA256SUMS: exactly the zips and the manifest (under its release name), and every sum right.
sums="$dist/${project}_${version}_SHA256SUMS"
[ -f "$sums" ] || fail "missing $(basename "$sums")"
want="$(printf '%s\n' $expected_zips "${project}_${version}_manifest.json" | sort)"
got="$(awk '{print $2}' "$sums" | sort)"
[ "$want" = "$got" ] || fail "$(basename "$sums") lists:
$got
want:
$want"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
cp "$dist"/*.zip "$work/"
cp "$manifest" "$work/${project}_${version}_manifest.json"
(cd "$work" && sha256sum --check --quiet "$sums") || fail "a checksum doesn't match"

# A signed build also has the detached signature, binary (the registry rejects an armored one).
sig="$sums.sig"
if [ "${REQUIRE_SIGNATURE:-}" = 1 ] && [ ! -f "$sig" ]; then
  fail "missing $(basename "$sig") (REQUIRE_SIGNATURE=1)"
fi
if [ -f "$sig" ]; then
  head -c 5 "$sig" | grep -q -- '-----' && fail "$(basename "$sig") is ASCII-armored; the registry needs a binary signature"
  echo "signature present ($(basename "$sig"))"
fi

# The version reached main.version (-ldflags -X does nothing, silently, when the variable is renamed).
python3 - "$dist/${project}_${version}_linux_amd64.zip" "${project}_v${version}" "$version" <<'PY' ||
import sys, zipfile
data = zipfile.ZipFile(sys.argv[1]).read(sys.argv[2])
sys.exit(0 if sys.argv[3].encode() in data else 1)
PY
  fail "the linux_amd64 binary doesn't carry its version (check -X main.version in .goreleaser.yml against main.go)"

# Terraform installs the linux_amd64 zip from a filesystem mirror and reads the provider's schema.
if command -v terraform >/dev/null 2>&1; then
  mirror="$work/mirror/registry.terraform.io/getauthproxy/authproxy"
  mkdir -p "$mirror" "$work/config"
  cp "$dist/${project}_${version}_linux_amd64.zip" "$mirror/"
  cat > "$work/terraformrc" <<EOF
provider_installation {
  filesystem_mirror {
    path    = "$work/mirror"
    include = ["registry.terraform.io/getauthproxy/authproxy"]
  }
}
EOF
  cat > "$work/config/main.tf" <<EOF
terraform {
  required_providers {
    authproxy = { source = "getauthproxy/authproxy", version = "$version" }
  }
}
EOF
  export TF_CLI_CONFIG_FILE="$work/terraformrc" CHECKPOINT_DISABLE=1 TF_IN_AUTOMATION=1
  terraform -chdir="$work/config" init -input=false -no-color >/dev/null || fail "terraform init from the mirror failed"
  terraform -chdir="$work/config" providers schema -json | python3 -c '
import json, sys
schemas = json.load(sys.stdin)["provider_schemas"]["registry.terraform.io/getauthproxy/authproxy"]
r, d = len(schemas["resource_schemas"]), len(schemas["data_source_schemas"])
assert r > 0 and d > 0, (r, d)
print(f"terraform installed {sys.argv[1]} from a mirror: {r} resources, {d} data sources")
' "$version" || fail "the installed provider has no schema"
else
  echo "terraform not on PATH: install check skipped"
fi

echo "release artifacts OK"
