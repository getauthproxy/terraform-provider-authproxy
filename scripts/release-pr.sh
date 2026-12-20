#!/usr/bin/env bash
# The `pr` job of .github/workflows/release-pr.yml: opens or updates the release PR.
#
#   plan  What to release. Nothing when CHANGELOG.md has no entries under "## [Unreleased]", or when its latest release
#         is not tagged yet (that release's tag job is running or failed). Otherwise the version (INPUT_VERSION, or the
#         next one from the Conventional Commit titles since the last tag), validated and written into
#         OUT_DIR/CHANGELOG.md by tools/release. Writes version=, why= and latest= to GITHUB_OUTPUT (version= when
#         there is nothing to do). Optional: INPUT_VERSION, RELEASE_DATE (default: today, UTC). Needs OUT_DIR.
#   push  Resets RELEASE_BRANCH to SHA (main), commits OUT_DIR/CHANGELOG.md on it through the contents API (a commit
#         GitHub signs as authproxy-bot's), then updates the open release PR or opens one. Needs VERSION, WHY, LATEST
#         (may be empty), SHA, REPO, RELEASE_BRANCH, OUT_DIR and GH_TOKEN (authproxy-bot's: a PR opened with a
#         workflow's GITHUB_TOKEN gets no CI).
#
# Run from the repository's checkout (fetch-depth 0). RELEASE_TOOL overrides `go run ./tools/release` (the tests).
# shellcheck disable=SC2153 # VERSION and the other inputs come from the environment
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
fail() { echo "::error::release-pr: $*" >&2; exit 1; }
need() { for v in "$@"; do [ -n "${!v:-}" ] || fail "$v is not set"; done; }
tool() { if [ -n "${RELEASE_TOOL:-}" ]; then "$RELEASE_TOOL" "$@"; else go -C "$root" run ./tools/release "$@"; fi; }
output() { echo "$1"; if [ -n "${GITHUB_OUTPUT:-}" ]; then echo "$1" >> "$GITHUB_OUTPUT"; fi; }
changelog="$PWD/CHANGELOG.md"

case "${1:-}" in
  plan)
    need OUT_DIR
    if [ -z "$(tool unreleased -file "$changelog")" ]; then
      echo "nothing under \"## [Unreleased]\" in CHANGELOG.md: no release PR"
      output "version="
      exit 0
    fi
    latest="$(tool latest -file "$changelog")"
    if [ -n "$latest" ] && ! git rev-parse -q --verify "refs/tags/v$latest" >/dev/null; then
      echo "::warning::CHANGELOG.md releases $latest but v$latest is not tagged yet (its tag job is running or failed): no release PR until it is"
      output "version="
      exit 0
    fi
    if [ -n "${INPUT_VERSION:-}" ]; then
      version="$INPUT_VERSION"
      why="set by hand"
    elif [ -n "$latest" ]; then
      version="$(git log --format=%s "v$latest..HEAD" | tool next -current "$latest")"
      why="from the Conventional Commit titles since v$latest"
    else
      fail "no release yet: run the workflow by hand with the version"
    fi
    tool prepare -version "$version" -date "${RELEASE_DATE:-$(date -u +%F)}" -file "$changelog" > "$OUT_DIR/CHANGELOG.md"
    output "version=$version"
    output "why=$why"
    output "latest=$latest"
    ;;
  push)
    need VERSION WHY SHA REPO RELEASE_BRANCH OUT_DIR GH_TOKEN
    [ -s "$OUT_DIR/CHANGELOG.md" ] || fail "no $OUT_DIR/CHANGELOG.md: run plan first"
    if gh api "repos/$REPO/git/ref/heads/$RELEASE_BRANCH" >/dev/null 2>&1; then
      gh api -X PATCH "repos/$REPO/git/refs/heads/$RELEASE_BRANCH" -f "sha=$SHA" -F force=true --jq '.object.sha'
    else
      gh api -X POST "repos/$REPO/git/refs" -f "ref=refs/heads/$RELEASE_BRANCH" -f "sha=$SHA" --jq '.object.sha'
    fi
    gh api -X PUT "repos/$REPO/contents/CHANGELOG.md" \
      -f "message=chore: release $VERSION" \
      -f "branch=$RELEASE_BRANCH" \
      -f "sha=$(git rev-parse "$SHA:CHANGELOG.md")" \
      -f "content=$(base64 -w0 "$OUT_DIR/CHANGELOG.md")" \
      --jq '.commit.sha'

    date="$(awk -v h="## [$VERSION] - " 'index($0, h) == 1 { print substr($0, length(h) + 1); exit }' "$OUT_DIR/CHANGELOG.md")"
    [ -n "$date" ] || fail "$OUT_DIR/CHANGELOG.md has no section for $VERSION"
    compare="${LATEST:+https://github.com/$REPO/compare/v$LATEST...$SHA}"
    body="$OUT_DIR/pr-body.md"
    {
      echo "Releases **$VERSION** ($WHY): moves the entries under \"Unreleased\" in CHANGELOG.md under"
      echo "\`## [$VERSION] - $date\` and updates the compare links. Main at \`$SHA\`${compare:+ ([changes]($compare))}."
      echo
      echo "Before merging (AuthProxy ADR-067 §16):"
      echo "- AuthProxy's contract run is green at this commit;"
      echo "- production serves every operation in \`internal/provider/required-operations.json\`."
      echo
      echo "On merge, authproxy-bot tags \`v$VERSION\`; the release workflow waits for the \`release\` environment's"
      echo "reviewer, then builds, signs, checks and publishes the release with the notes below. Another version: run"
      echo "the Release PR workflow by hand with it. Other notes: edit CHANGELOG.md on main (this branch is rebuilt from"
      echo "main on every push)."
      echo
      echo "## Notes"
      echo
      tool notes -version "$VERSION" -file "$OUT_DIR/CHANGELOG.md"
    } > "$body"

    number="$(gh api "repos/$REPO/pulls?state=open&base=main&head=${REPO%%/*}:$RELEASE_BRANCH" --jq '.[0].number // empty')"
    if [ -n "$number" ]; then
      gh api -X PATCH "repos/$REPO/pulls/$number" -f "title=chore: release $VERSION" -F "body=@$body" --jq '.html_url'
    else
      gh api -X POST "repos/$REPO/pulls" -f "title=chore: release $VERSION" -f "head=$RELEASE_BRANCH" -f base=main \
        -F "body=@$body" --jq '.html_url'
    fi
    ;;
  *) fail "usage: release-pr.sh plan|push" ;;
esac
