#!/usr/bin/env bash
# The `tag` job of .github/workflows/release-pr.yml: tags a merged release PR.
#
#   check   Did this push (BEFORE..SHA) release a version? Writes version=X.Y.Z to GITHUB_OUTPUT, or version= when the
#           latest release in CHANGELOG.md is unchanged. When it did, it must be the release PR's merge, checked by
#           what it contains, not only by who merged it:
#           - BEFORE..SHA changes CHANGELOG.md and nothing else;
#           - CHANGELOG.md at SHA is byte for byte what tools/release prepare makes from the one at BEFORE (same
#             version, the heading's date): no hand edit, no PR built from an older main;
#           - SHA is the merge of a merged PR from RELEASE_BRANCH of this repository into main, opened by BOT_LOGIN, and
#             that PR has exactly one commit: authored by BOT_LOGIN, committed by web-flow and verified, which is what
#             GitHub records for a commit the bot makes through the git data API (GitHub signs it as web-flow).
#           Anything else fails, with no tag. Needs BEFORE, SHA, REPO, RELEASE_BRANCH and GH_TOKEN (pull requests:
#           read). The PR lookup is retried (RETRIES times, RETRY_SLEEP seconds apart): GitHub can lag after a merge.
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
    bot="${BOT_LOGIN:-authproxy-bot[bot]}"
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
    # Strict: fails unless after.md is exactly what the release PR makes from before.md.
    version="$(tool introduced -before "$tmp/before.md" -file "$tmp/after.md")"
    if [ -z "$version" ]; then
      echo "the latest release in CHANGELOG.md is unchanged: nothing to tag"
      output "version="
      exit 0
    fi
    changed="$(git diff --name-only "$before" "$SHA" --)"
    [ "$changed" = CHANGELOG.md ] || fail "the push releasing $version changes more than CHANGELOG.md: $(echo "$changed" | tr '\n' ' ')"

    attempt=1
    while :; do
      pr="$(gh api "repos/$REPO/commits/$SHA/pulls" | jq -c --arg sha "$SHA" --arg repo "$REPO" --arg branch "$RELEASE_BRANCH" \
        '[.[] | select(.merged_at != null and .merge_commit_sha == $sha and .base.ref == "main"
          and .head.ref == $branch and .head.repo.full_name == $repo)]')"
      [ "$(jq length <<< "$pr")" != 1 ] || break
      [ "$attempt" -lt "${RETRIES:-5}" ] || fail "CHANGELOG.md gained the section $version in $SHA, which is not the merge of a release PR from $RELEASE_BRANCH: no tag (tag it by hand if this release is intended)"
      echo "no merged release PR for $SHA yet (attempt $attempt), retrying"
      attempt=$((attempt + 1))
      sleep "${RETRY_SLEEP:-10}"
    done
    number="$(jq -r '.[0].number' <<< "$pr")"
    opener="$(jq -r '.[0].user.login' <<< "$pr")"
    [ "$opener" = "$bot" ] || fail "release PR #$number was opened by $opener, not $bot: no tag"
    commits="$(gh api "repos/$REPO/pulls/$number/commits?per_page=100")"
    # The bot makes the commit through the git data API without naming a committer, so GitHub signs it and records
    # web-flow as committer (naming the bot as committer would leave it unsigned). The author's login comes from the
    # author email, which anyone can set; what makes it the bot's is the rest: release/next only takes the bot's pushes
    # (ruleset), the PR was opened by the bot (not forgeable), and the content is checked above byte for byte.
    jq -e --arg bot "$bot" 'length == 1 and .[0].author.login == $bot and .[0].committer.login == "web-flow"
      and .[0].commit.verification.verified == true' <<< "$commits" >/dev/null ||
      fail "release PR #$number must hold exactly one verified commit authored by $bot and committed by web-flow, it holds: $(jq -c '[.[] | {author: .author.login, committer: .committer.login, verified: .commit.verification.verified}]' <<< "$commits")"
    echo "$SHA is the merge of release PR #$number for $version (opened by $bot, one verified commit by $bot, CHANGELOG.md only, as prepared)"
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
