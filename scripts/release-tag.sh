#!/usr/bin/env bash
# The `tag` job of .github/workflows/release-pr.yml: tags a merged release PR.
#
#   check   Did this push (BEFORE..SHA) release a version? Writes version=X.Y.Z to GITHUB_OUTPUT, or version= when the
#           latest release in CHANGELOG.md is unchanged. Fails when CHANGELOG.md gained a release section in anything
#           but the merge of the release PR from RELEASE_BRANCH (same repository, into main), or anything more than
#           one section on top. Needs BEFORE, SHA, REPO, RELEASE_BRANCH and GH_TOKEN (pull requests: read).
#   create  Creates the lightweight tag vVERSION on SHA. A re-run finds it on SHA and stops; a tag on another commit
#           fails. Needs VERSION, SHA, REPO and GH_TOKEN: authproxy-bot's, so the tag starts release.yml.
#
# Run from the repository's checkout (fetch-depth 0). RELEASE_TOOL overrides `go run ./tools/release` (the tests).
# shellcheck disable=SC2153 # VERSION and the other inputs come from the environment
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
fail() { echo "::error::release-tag: $*" >&2; exit 1; }
need() { for v in "$@"; do [ -n "${!v:-}" ] || fail "$v is not set"; done; }
tool() { if [ -n "${RELEASE_TOOL:-}" ]; then "$RELEASE_TOOL" "$@"; else go -C "$root" run ./tools/release "$@"; fi; }
output() { echo "$1"; if [ -n "${GITHUB_OUTPUT:-}" ]; then echo "$1" >> "$GITHUB_OUTPUT"; fi; }

case "${1:-}" in
  check)
    need SHA REPO RELEASE_BRANCH GH_TOKEN
    before="${BEFORE:-}"
    if [ -z "$before" ] || ! git cat-file -e "$before^{commit}" 2>/dev/null || ! git cat-file -e "$before:CHANGELOG.md" 2>/dev/null; then
      echo "no CHANGELOG.md before this push: nothing to tag"
      output "version="
      exit 0
    fi
    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' EXIT
    git show "$before:CHANGELOG.md" > "$tmp/before.md"
    git show "$SHA:CHANGELOG.md" > "$tmp/after.md"
    version="$(tool introduced -before "$tmp/before.md" -file "$tmp/after.md")"
    if [ -z "$version" ]; then
      echo "the latest release in CHANGELOG.md is unchanged: nothing to tag"
      output "version="
      exit 0
    fi
    n="$(gh api "repos/$REPO/commits/$SHA/pulls" | jq --arg sha "$SHA" --arg repo "$REPO" --arg branch "$RELEASE_BRANCH" \
      '[.[] | select(.merged_at != null and .merge_commit_sha == $sha and .base.ref == "main"
        and .head.ref == $branch and .head.repo.full_name == $repo)] | length')"
    [ "$n" = 1 ] || fail "CHANGELOG.md gained the section $version in $SHA, which is not the merge of a release PR from $RELEASE_BRANCH: no tag (tag it by hand if this release is intended)"
    echo "$SHA is the merge of the release PR for $version"
    output "version=$version"
    ;;
  create)
    need VERSION SHA REPO GH_TOKEN
    tag="v$VERSION"
    if existing="$(gh api "repos/$REPO/git/ref/tags/$tag" --jq '.object.sha' 2>/dev/null)"; then
      [ "$existing" = "$SHA" ] || fail "$tag already exists on $existing, not on $SHA"
      echo "$tag already points at $SHA"
      exit 0
    fi
    gh api -X POST "repos/$REPO/git/refs" -f "ref=refs/tags/$tag" -f "sha=$SHA" --jq '.ref'
    echo "::notice::$tag created on $SHA by authproxy-bot; release.yml now waits for the release environment's reviewer"
    ;;
  *) fail "usage: release-tag.sh check|create" ;;
esac
