#!/usr/bin/env bash
# The `pr` job of .github/workflows/release-pr.yml: opens or updates the release PR.
#
#   plan  What to release. Nothing when CHANGELOG.md has no entries under "## [Unreleased]", or when its latest release
#         is not tagged yet (that release's tag job is running or failed). Otherwise the version (INPUT_VERSION, or the
#         next one from the Conventional Commits since the last tag: titles and BREAKING CHANGE footers), validated
#         and written into OUT_DIR/CHANGELOG.md by tools/release. Writes version=, why= and latest= to GITHUB_OUTPUT (version= when
#         there is nothing to do). Optional: INPUT_VERSION, RELEASE_DATE (default: today, UTC). Needs OUT_DIR.
#   push  Builds the release commit and points RELEASE_BRANCH at it, then updates the open release PR or opens one.
#         Only when SHA is still main's tip (a newer push has its own run). The commit is made atomically through the
#         git data API: a tree (SHA's tree + OUT_DIR/CHANGELOG.md), a commit with parent SHA (GitHub signs an App's
#         API commits), then one ref update (force) or creation. The branch never equals main, so GitHub never closes
#         the open PR for an empty diff. If GitHub refuses the update because main's workflows changed since the
#         branch was made (an App needs the `workflows` permission to move a branch across workflow changes; we don't
#         grant it), the branch is deleted and created again on the commit: GitHub closes the old PR and a new one is
#         opened. Needs VERSION, WHY, LATEST (may be empty), SHA, REPO, RELEASE_BRANCH, OUT_DIR and GH_TOKEN
#         (authproxy-bot's: a PR opened with a workflow's GITHUB_TOKEN gets no CI).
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
      version="$(git log --format=%B%x00 "v$latest..HEAD" | tool next -current "$latest")"
      why="from the Conventional Commits since v$latest"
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
    tip="$(gh api "repos/$REPO/git/ref/heads/main" --jq '.object.sha')"
    if [ "$tip" != "$SHA" ]; then
      echo "::notice::main moved on to $tip since $SHA: its own run updates the release PR"
      exit 0
    fi

    jq -n --arg base "$(git rev-parse "$SHA^{tree}")" --rawfile content "$OUT_DIR/CHANGELOG.md" \
      '{base_tree: $base, tree: [{path: "CHANGELOG.md", mode: "100644", type: "blob", content: $content}]}' > "$OUT_DIR/tree.json"
    tree="$(gh api -X POST "repos/$REPO/git/trees" --input "$OUT_DIR/tree.json" --jq '.sha')"
    jq -n --arg tree "$tree" --arg parent "$SHA" --arg message "chore: release $VERSION" \
      '{message: $message, tree: $tree, parents: [$parent]}' > "$OUT_DIR/commit.json"
    commit="$(gh api -X POST "repos/$REPO/git/commits" --input "$OUT_DIR/commit.json" --jq '.sha')"
    echo "release commit $commit (tree $tree, parent $SHA)"

    jq -n --arg sha "$commit" '{sha: $sha, force: true}' > "$OUT_DIR/ref-update.json"
    jq -n --arg sha "$commit" --arg ref "refs/heads/$RELEASE_BRANCH" '{ref: $ref, sha: $sha}' > "$OUT_DIR/ref-create.json"
    if gh api "repos/$REPO/git/ref/heads/$RELEASE_BRANCH" >/dev/null 2>&1; then
      if ! err="$(gh api -X PATCH "repos/$REPO/git/refs/heads/$RELEASE_BRANCH" --input "$OUT_DIR/ref-update.json" 2>&1 >/dev/null)"; then
        # shellcheck disable=SC2016 # literal backquotes: GitHub's message
        case "$err" in
          *'without `workflows` permission'*)
            echo "::warning::GitHub refused to move $RELEASE_BRANCH across a workflow change ($err): recreating it; the open release PR closes and a new one opens"
            gh api -X DELETE "repos/$REPO/git/refs/heads/$RELEASE_BRANCH" >/dev/null
            gh api -X POST "repos/$REPO/git/refs" --input "$OUT_DIR/ref-create.json" --jq '.object.sha' ;;
          *) fail "updating $RELEASE_BRANCH: $err" ;;
        esac
      fi
    else
      gh api -X POST "repos/$REPO/git/refs" --input "$OUT_DIR/ref-create.json" --jq '.object.sha'
    fi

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
      echo "On merge, authproxy-bot tags \`v$VERSION\` (only if this PR is still its one commit and main's CHANGELOG"
      echo "is unchanged); the release workflow waits for the \`release\` environment's reviewer, then builds, signs,"
      echo "checks and publishes the release with the notes below. Another version: run the Release PR workflow by"
      echo "hand with it. Other notes: edit CHANGELOG.md on main (this branch is rebuilt from main on every push)."
      echo
      echo "## Notes"
      echo
      tool notes -version "$VERSION" -file "$OUT_DIR/CHANGELOG.md"
    } > "$body"

    number="$(gh api "repos/$REPO/pulls?state=open&base=main&head=${REPO%%/*}:$RELEASE_BRANCH" --jq '.[0].number // empty')"
    if [ -n "$number" ]; then
      jq -n --arg title "chore: release $VERSION" --rawfile body "$body" '{title: $title, body: $body}' > "$OUT_DIR/pr.json"
      gh api -X PATCH "repos/$REPO/pulls/$number" --input "$OUT_DIR/pr.json" --jq '.html_url'
    else
      jq -n --arg title "chore: release $VERSION" --arg head "$RELEASE_BRANCH" --rawfile body "$body" \
        '{title: $title, head: $head, base: "main", body: $body}' > "$OUT_DIR/pr.json"
      gh api -X POST "repos/$REPO/pulls" --input "$OUT_DIR/pr.json" --jq '.html_url'
    fi
    ;;
  *) fail "usage: release-pr.sh plan|push" ;;
esac
