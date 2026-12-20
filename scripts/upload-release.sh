#!/usr/bin/env bash
# Publishes the GitHub release for the tag being released, from exactly the files scripts/check-release-artifacts.sh
# checked in dist/: the eight zips, SHA256SUMS, its signature, and the registry manifest under its release name.
#   1. creates a DRAFT release with them (invisible, so the Terraform Registry sees nothing half-uploaded);
#   2. checks what GitHub stored: the same eleven names, sizes and SHA-256 digests (an asset without a digest fails);
#   3. publishes it, with the notes from RELEASE_NOTES_FILE (the CHANGELOG section): a pre-release for a `-` version;
#      otherwise marked latest only when no higher final v* tag exists (a patch of an older line stays not latest).
# A draft left by an earlier failed run of the same tag is replaced; a published release for the tag is never touched
# (the run fails). Only in the release workflow: needs GITHUB_REF_NAME (the tag), GITHUB_REPOSITORY, GH_TOKEN and
# RELEASE_NOTES_FILE.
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
notes="${RELEASE_NOTES_FILE:-}"
[ -n "$notes" ] && [ -s "$notes" ] || fail "RELEASE_NOTES_FILE is not set or empty"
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

flags=(--draft --verify-tag --title "$tag" --notes-file "$notes")
prerelease=false
case "$version" in *-*) flags+=(--prerelease); prerelease=true ;; esac
gh release create "$tag" --repo "$GITHUB_REPOSITORY" "${flags[@]}" "${files[@]}"
echo "draft release $tag created with ${#files[@]} files"

# What GitHub stored must be exactly what was checked, before anyone can see it.
want="$(for f in "${files[@]}"; do printf '%s %s sha256:%s\n' "$(basename "$f")" "$(wc -c < "$f" | tr -d ' ')" \
  "$(sha256sum "$f" | cut -d' ' -f1)"; done | sort)"
id="$(gh release view "$tag" --repo "$GITHUB_REPOSITORY" --json databaseId --jq .databaseId)"
[ "$(gh api "repos/$GITHUB_REPOSITORY/releases/$id" --jq .draft)" = true ] || fail "$tag is no longer a draft; it is left alone"
have="$(gh api "repos/$GITHUB_REPOSITORY/releases/$id/assets?per_page=100" \
  --jq '.[] | "\(.name) \(.size) \(.digest // "")"' | sort)"
while read -r name size digest; do
  line="$(printf '%s\n' "$have" | awk -v n="$name" '$1 == n')"
  [ -n "$line" ] || fail "the draft lacks $name"
  read -r _ hsize hdigest <<< "$line"
  [ "$hsize" = "$size" ] || fail "$name: the draft holds $hsize bytes, not $size"
  [ -n "$hdigest" ] || fail "$name: GitHub reports no digest for it"
  [ "$hdigest" = "$digest" ] || fail "$name: the draft's digest is $hdigest, not $digest"
done <<< "$want"
[ "$(printf '%s\n' "$have" | grep -c .)" = "${#files[@]}" ] || fail "the draft holds other assets: $(printf '%s' "$have" | cut -d' ' -f1 | tr '\n' ' ')"
echo "the draft holds exactly the ${#files[@]} checked files"

if [ "$prerelease" = true ]; then
  gh release edit "$tag" --repo "$GITHUB_REPOSITORY" --draft=false --prerelease
else
  # The tags of the checkout (release.yml fetches them all).
  highest="$(git tag --list 'v*' | sed -n 's/^v//p' | grep -E '^[0-9]+\.[0-9]+\.[0-9]+$' | sort -t. -k1,1n -k2,2n -k3,3n | tail -1)"
  latest=true
  if [ -n "$highest" ] && [ "$highest" != "$version" ] && \
    [ "$(printf '%s\n%s\n' "$highest" "$version" | sort -t. -k1,1n -k2,2n -k3,3n | tail -1)" = "$highest" ]; then
    latest=false
    echo "v$highest is higher: $tag is not marked latest"
  fi
  gh release edit "$tag" --repo "$GITHUB_REPOSITORY" --draft=false "--latest=$latest"
fi
[ "$(gh release view "$tag" --repo "$GITHUB_REPOSITORY" --json isDraft --jq .isDraft)" = false ] || fail "$tag is still a draft"
echo "release $tag published: $(gh release view "$tag" --repo "$GITHUB_REPOSITORY" --json url --jq .url)"
