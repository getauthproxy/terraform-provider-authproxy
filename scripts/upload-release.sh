#!/usr/bin/env bash
# Creates the DRAFT GitHub release for the tag being released, from exactly the files scripts/check-release-artifacts.sh
# checked in dist/: the eight zips, SHA256SUMS, its signature, and the registry manifest under its release name.
# A draft left by an earlier failed run of the same tag is replaced; a published release for the tag is never touched
# (the run fails). Only in the release workflow: needs GITHUB_REF_NAME (the tag), GITHUB_REPOSITORY and GH_TOKEN.
# Usage: scripts/upload-release.sh [dist]
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
dist="$(cd "${1:-dist}" && pwd)"
project="terraform-provider-authproxy"

fail() { echo "upload-release: $*" >&2; exit 1; }

tag="${GITHUB_REF_NAME:-}"
[ -n "$tag" ] || fail "GITHUB_REF_NAME (the tag) is not set"
[ -n "${GITHUB_REPOSITORY:-}" ] || fail "GITHUB_REPOSITORY is not set"
[ -n "${GH_TOKEN:-}" ] || fail "GH_TOKEN is not set"
version="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["version"])' "$dist/metadata.json")"
[ "v$version" = "$tag" ] || fail "dist/ holds version $version, not the tag $tag"

cp "$root/terraform-registry-manifest.json" "$dist/${project}_${version}_manifest.json"
files=()
for f in "$dist/${project}_${version}"_*.zip "$dist/${project}_${version}_SHA256SUMS" \
  "$dist/${project}_${version}_SHA256SUMS.sig" "$dist/${project}_${version}_manifest.json"; do
  [ -f "$f" ] || fail "missing $(basename "$f")"
  files+=("$f")
done
[ "${#files[@]}" = 11 ] || fail "want 11 files (8 zips, SHA256SUMS, .sig, manifest), have ${#files[@]}"

if draft="$(gh release view "$tag" --repo "$GITHUB_REPOSITORY" --json isDraft --jq .isDraft 2>/dev/null)"; then
  [ "$draft" = true ] || fail "a published release for $tag already exists; it is left alone"
  echo "replacing the draft an earlier run of $tag left"
  gh release delete "$tag" --repo "$GITHUB_REPOSITORY" --yes
fi

flags=(--draft --verify-tag --title "$tag" --notes "Paste the CHANGELOG section for $tag, then publish.")
case "$version" in *-*) flags+=(--prerelease) ;; esac
gh release create "$tag" --repo "$GITHUB_REPOSITORY" "${flags[@]}" "${files[@]}"
echo "draft release $tag created with ${#files[@]} files"
