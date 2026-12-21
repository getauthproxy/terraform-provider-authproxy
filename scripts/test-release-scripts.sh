#!/usr/bin/env bash
# Tests scripts/release-pr.sh, scripts/release-tag.sh and scripts/upload-release.sh without GitHub: a throwaway git
# repository, the real tools/release, and a fake gh (scripts/testdata/fake_gh.py) whose state and calls are checked.
# Needs git, go, jq, python3. Usage: scripts/test-release-scripts.sh (CI runs it; `make test-release-scripts`).
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

mkdir -p "$tmp/bin"
go -C "$root" build -o "$tmp/bin/release" ./tools/release
printf '#!/bin/sh\nexec python3 %q "$@"\n' "$root/scripts/testdata/fake_gh.py" > "$tmp/bin/gh"
chmod +x "$tmp/bin/gh"
export PATH="$tmp/bin:$PATH" RELEASE_TOOL="$tmp/bin/release" GH_TOKEN=fake-token
export REPO=getauthproxy/terraform-provider-authproxy RELEASE_BRANCH=release/next FAKE_GH_STATE="$tmp/state.json" RETRY_SLEEP=0
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.com GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.com
unset GITHUB_OUTPUT

passed=0
fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { passed=$((passed + 1)); echo "ok - $*"; }
state() { jq -r "$1" "$FAKE_GH_STATE"; }
reset_state() { # reset_state [json merged into the empty state]
  jq -n --arg repo "$REPO" --argjson extra "${1:-{\}}" \
    '{repo: $repo, refs: {}, commit_pulls: {}, pull_commits: {}, pulls: [], trees: [], commits: {}, releases: [],
      calls: [], knobs: {}} * $extra' \
    > "$FAKE_GH_STATE"
}
# expect_fail <message part> <command...>: the command fails and says so.
expect_fail() {
  local want="$1"; shift
  local out
  if out="$("$@" 2>&1)"; then fail "succeeded, expected a failure with '$want': $out"; fi
  [[ "$out" == *"$want"* ]] || fail "expected '$want' in: $out"
}
outputs() { GITHUB_OUTPUT="$tmp/out" "$@" >/dev/null && cat "$tmp/out" && rm -f "$tmp/out"; }

B=https://github.com/$REPO
changelog() { # changelog <unreleased entries> [extra release sections, newest first] — 0.1.0 is always released
  printf '# Changelog\n\n## [Unreleased]\n\n%s%s## [0.1.0] - 2026-12-20\n\nFirst release.\n\n[Unreleased]: %s/compare/v%s...HEAD\n%s[0.1.0]: %s/releases/tag/v0.1.0\n' \
    "${1:+$1$'\n\n'}" "${2:-}" "$B" "${3:-0.1.0}" "${4:-}" "$B"
}

# A repository at v0.1.0, then commits on top.
repo="$tmp/repo"
git init -q -b main "$repo"
cd "$repo"
changelog "" > CHANGELOG.md
git add CHANGELOG.md && git commit -qm "chore: release 0.1.0 (#18)" && git tag v0.1.0
v010="$(git rev-parse HEAD)"

# ---------------------------------------------------------------- release-pr.sh plan
export OUT_DIR="$tmp/out-dir" RELEASE_DATE=2027-01-02
mkdir -p "$OUT_DIR"
[ "$(outputs "$root/scripts/release-pr.sh" plan)" = "version=" ] || fail "plan at the tag"
ok "plan: nothing under Unreleased, no release PR"

echo x > a && git add a && git commit -qm "fix(client): a fix"
changelog "### Fixed"$'\n\n'"- A fix." > CHANGELOG.md && git commit -qam "docs: changelog entry"
got="$(outputs "$root/scripts/release-pr.sh" plan)"
[ "$got" = $'version=0.1.1\nwhy=from the Conventional Commits since v0.1.0\nlatest=0.1.0' ] || fail "plan fix: $got"
grep -q '^## \[0.1.1\] - 2027-01-02$' "$OUT_DIR/CHANGELOG.md" || fail "plan fix: no 0.1.1 section"
grep -q "^\[0.1.1\]: $B/compare/v0.1.0...v0.1.1$" "$OUT_DIR/CHANGELOG.md" || fail "plan fix: no compare link"
ok "plan: fixes only → 0.1.1, CHANGELOG prepared"

echo y > b && git add b && git commit -qm "feat(site): a feature (#20)"
[ "$(outputs "$root/scripts/release-pr.sh" plan | head -1)" = "version=0.2.0" ] || fail "plan feat"
ok "plan: a feat → 0.2.0"

# From the fixes-only commit (0.1.1 by titles), a footer alone makes it a minor.
git checkout -q -b footer HEAD~1
[ "$(outputs "$root/scripts/release-pr.sh" plan | head -1)" = "version=0.1.1" ] || fail "plan fix only"
echo f > f && git add f && git commit -qm "fix: a"$'\n\n'"BREAKING CHANGE: ids changed"
[ "$(outputs "$root/scripts/release-pr.sh" plan | head -1)" = "version=0.2.0" ] || fail "plan footer"
git checkout -q main && git branch -qD footer
ok "plan: a BREAKING CHANGE footer counts as breaking (0.x → minor)"

[ "$(INPUT_VERSION=1.0.0 outputs "$root/scripts/release-pr.sh" plan | head -2)" = $'version=1.0.0\nwhy=set by hand' ] || fail "plan input"
ok "plan: the version input wins"
expect_fail "not newer than the latest release 0.1.0" env INPUT_VERSION=0.1.0 "$root/scripts/release-pr.sh" plan
expect_fail "final versions only" env INPUT_VERSION=0.2.0-rc.1 "$root/scripts/release-pr.sh" plan
expect_fail "not a version" env INPUT_VERSION='v0.2.0' "$root/scripts/release-pr.sh" plan
ok "plan: a bad version input fails"

expect_fail "OUT_DIR is not set" env -u OUT_DIR "$root/scripts/release-pr.sh" plan
ok "plan: needs OUT_DIR"

# ---------------------------------------------------------------- release-pr.sh push
"$root/scripts/release-pr.sh" plan >/dev/null
head_sha="$(git rev-parse HEAD)"
push() { VERSION=0.2.0 WHY="from the Conventional Commits since v0.1.0" LATEST=0.1.0 SHA="${1:-$head_sha}" "$root/scripts/release-pr.sh" push; }
reset_state "{\"refs\": {\"refs/heads/main\": \"$head_sha\"}}"
push >/dev/null
[ "$(state '.commits | length')" = 1 ] || fail "push: commits"
[ "$(state '.commits[].message')" = "chore: release 0.2.0" ] || fail "push: message"
[ "$(state '.commits[].parents | join(",")')" = "$head_sha" ] || fail "push: parent"
[ "$(state '.commits[].base_tree')" = "$(git rev-parse "HEAD^{tree}")" ] || fail "push: base tree"
[ "$(state '.commits[].content')" = "$(cat "$OUT_DIR/CHANGELOG.md")" ] || fail "push: content"
[ "$(state '.refs["refs/heads/release/next"]')" = "$(state '.commits | keys[0]')" ] || fail "push: branch on the commit"
[ "$(state '[.calls[] | select(.path | endswith("git/refs/heads/release/next")) | .api] | map(select(. != "GET")) | length')" = 0 ] || fail "push: a new branch was patched"
[ "$(state '.pulls | length')" = 1 ] || fail "push: PR count"
[ "$(state '.pulls[0].title')" = "chore: release 0.2.0" ] || fail "push: PR title"
[ "$(state '.pulls[0].head + ">" + .pulls[0].base')" = "release/next>main" ] || fail "push: PR branches"
body="$(state '.pulls[0].body')"
for want in "Releases **0.2.0**" "## [0.2.0] - 2027-01-02" "contract run is green" "required-operations.json" \
  "compare/v0.1.0...$head_sha" "### Fixed" "- A fix."; do
  [[ "$body" == *"$want"* ]] || fail "push: PR body lacks '$want'"
done
ok "push: one signed commit (main's tree + CHANGELOG, parent main) made through the API, branch created on it, PR opened"

# A later push to main: one forced ref update straight to the new commit; the open PR stays open and is updated.
echo z > c && git add c && git commit -qm "feat!: drop a field"
"$root/scripts/release-pr.sh" plan >/dev/null
head2="$(git rev-parse HEAD)"
jq --arg sha "$head2" '.refs["refs/heads/main"] = $sha' "$FAKE_GH_STATE" > "$tmp/s" && mv "$tmp/s" "$FAKE_GH_STATE"
push "$head2" >/dev/null
[ "$(state '[.calls[] | select(.api == "PATCH" and (.path | endswith("git/refs/heads/release/next")))] | length')" = 1 ] || fail "push 2: not one ref update"
[ "$(state '[.calls[] | select(.api == "PATCH" and (.path | endswith("git/refs/heads/release/next")))][0].fields | .force == true and (.sha | startswith("k"))')" = true ] || fail "push 2: the update isn't forced onto the new commit"
[ "$(state '.pulls | length')" = 1 ] && [ "$(state '.pulls[0].state')" = open ] || fail "push 2: the PR was closed or duplicated"
[ "$(state '[.calls[] | select(.api == "PATCH" and (.path | endswith("/pulls/1")))] | length')" = 1 ] || fail "push 2: PR not updated"
ok "push: an existing branch moves to the new commit in one forced update; the PR stays open (head never equals main)"

# GitHub refuses the move across a workflow change (no `workflows` permission): recreate the branch, a new PR opens.
jq '.knobs.patch_ref_error = "gh: refusing to allow a GitHub App to create or update workflow `.github/workflows/ci.yml` without `workflows` permission (HTTP 422)"' \
  "$FAKE_GH_STATE" > "$tmp/s" && mv "$tmp/s" "$FAKE_GH_STATE"
push "$head2" >"$tmp/err" 2>&1
grep -q "recreating it" "$tmp/err" || fail "push 3: no warning"
[ "$(state '[.calls[] | select(.api == "DELETE")] | length')" = 1 ] || fail "push 3: not deleted"
[ "$(state '.pulls | map(.state) | join(",")')" = "closed,open" ] || fail "push 3: PRs $(state '.pulls | map(.state) | join(",")')"
[ "$(state '.refs["refs/heads/release/next"]')" = "$(state '.commits | keys | max')" ] || fail "push 3: branch"
jq '.knobs.patch_ref_error = "gh: Server Error (HTTP 500)"' "$FAKE_GH_STATE" > "$tmp/s" && mv "$tmp/s" "$FAKE_GH_STATE"
expect_fail "updating release/next: gh: Server Error" push "$head2"
[ "$(state '[.calls[] | select(.api == "DELETE")] | length')" = 1 ] || fail "push 4: deleted on another error"
jq '.knobs.patch_ref_error = "gh: workflow run in progress (HTTP 409)"' "$FAKE_GH_STATE" > "$tmp/s" && mv "$tmp/s" "$FAKE_GH_STATE"
expect_fail "updating release/next: gh: workflow run" push "$head2"
[ "$(state '[.calls[] | select(.api == "DELETE")] | length')" = 1 ] || fail "push 5: deleted on an error that only mentions a workflow"
ok "push: a refused move across a workflow change recreates the branch (new PR); any other error fails, branch kept"

# main moved on since this run started: nothing is pushed.
reset_state "{\"refs\": {\"refs/heads/main\": \"$head2\"}}"
push "$head_sha" >/dev/null
[ "$(state '[.calls[] | select(.api != "GET")] | length')" = 0 ] || fail "push: pushed for an old main"
ok "push: only for main's tip"

rm "$OUT_DIR/CHANGELOG.md"
expect_fail "run plan first" env VERSION=0.2.0 WHY=w LATEST=0.1.0 SHA="$head2" "$root/scripts/release-pr.sh" push
ok "push: refuses without plan's CHANGELOG"

# ---------------------------------------------------------------- the merge: release-tag.sh check / create
before="$(git rev-parse HEAD)"
"$root/scripts/release-pr.sh" plan >/dev/null
cp "$OUT_DIR/CHANGELOG.md" CHANGELOG.md && git commit -qam "chore: release 0.2.0 (#21)"
merge="$(git rev-parse HEAD)"
# What GitHub records for the commit the bot makes through the git data API (as on release PR #21, 2026-12-21).
one_bot_commit='[{"author": {"login": "authproxy-bot[bot]"}, "committer": {"login": "web-flow"}, "commit": {"verification": {"verified": true}}}]'
pr() { # pr <head ref> <head repo> <merged?> [the PR's commits] [who opened the PR]
  jq -n --arg sha "$merge" --arg ref "$1" --arg repo "$2" --argjson merged "$3" \
    --argjson commits "${4:-$one_bot_commit}" --arg user "${5:-authproxy-bot[bot]}" \
    '{commit_pulls: {($sha): [{number: 21, user: {login: $user}, merged_at: (if $merged then "2027-01-02T10:00:00Z" else null end),
      merge_commit_sha: $sha, base: {ref: "main"}, head: {ref: $ref, repo: {full_name: $repo}}}]},
      pull_commits: {"21": $commits}}'
}
reset_state "$(pr release/next "$REPO" true)"
[ "$(BEFORE="$before" SHA="$merge" outputs "$root/scripts/release-tag.sh" check)" = "version=0.2.0" ] || fail "check: merge"
ok "check: the release PR's merge releases 0.2.0"

reset_state "$(pr feature "$REPO" true)"
expect_fail "not the merge of a release PR" env BEFORE="$before" SHA="$merge" "$root/scripts/release-tag.sh" check
reset_state "$(pr release/next someone/fork true)"
expect_fail "not the merge of a release PR" env BEFORE="$before" SHA="$merge" "$root/scripts/release-tag.sh" check
reset_state "$(pr release/next "$REPO" false)"
expect_fail "not the merge of a release PR" env BEFORE="$before" SHA="$merge" "$root/scripts/release-tag.sh" check
reset_state
expect_fail "not the merge of a release PR" env BEFORE="$before" SHA="$merge" "$root/scripts/release-tag.sh" check
ok "check: a section added by another branch, a fork, an unmerged PR or a direct push gets no tag"

reset_state "$(pr release/next "$REPO" true "$one_bot_commit" someone)"
expect_fail "release PR #21 was opened by someone, not authproxy-bot[bot]" env BEFORE="$before" SHA="$merge" "$root/scripts/release-tag.sh" check
ok "check: a release PR opened by someone else gets no tag"

bot='{"author": {"login": "authproxy-bot[bot]"}, "committer": {"login": "web-flow"}, "commit": {"verification": {"verified": true}}}'
for commits in "[$bot, $bot]" '[{"author": {"login": "someone"}, "committer": {"login": "web-flow"}, "commit": {"verification": {"verified": true}}}]' \
  '[{"author": {"login": "authproxy-bot[bot]"}, "committer": {"login": "web-flow"}, "commit": {"verification": {"verified": false}}}]' \
  '[{"author": {"login": "authproxy-bot[bot]"}, "committer": {"login": "someone"}, "commit": {"verification": {"verified": true}}}]' \
  '[{"author": {"login": "authproxy-bot[bot]"}, "committer": {"login": "authproxy-bot[bot]"}, "commit": {"verification": {"verified": true}}}]' \
  '[{"author": null, "committer": {"login": "web-flow"}, "commit": {"verification": {"verified": true}}}]' '[]'; do
  reset_state "$(pr release/next "$REPO" true "$commits")"
  expect_fail "exactly one verified commit authored by authproxy-bot[bot] and committed by web-flow" env BEFORE="$before" SHA="$merge" "$root/scripts/release-tag.sh" check
done
ok "check: a release PR with a second commit, a commit by someone else, committed by anyone but web-flow, unverified or empty gets no tag"

reset_state "$(pr release/next "$REPO" true | jq '.knobs.pulls_lag = 3')"
[ "$(BEFORE="$before" SHA="$merge" outputs "$root/scripts/release-tag.sh" check)" = "version=0.2.0" ] || fail "check: lag"
reset_state "$(pr release/next "$REPO" true | jq '.knobs.pulls_lag = 5')"
expect_fail "not the merge of a release PR" env BEFORE="$before" SHA="$merge" "$root/scripts/release-tag.sh" check
[ "$(state '[.calls[] | select(.path | endswith("/pulls") and startswith("repos/\(env.REPO)/commits/"))] | length')" = 5 ] || fail "check: retries"
ok "check: the PR lookup is retried (5 times) while GitHub lags after the merge"

# What the merge contains: code riding along, or a CHANGELOG that isn't what the release PR makes.
git checkout -q -b smuggle "$before"
"$root/scripts/release-pr.sh" plan >/dev/null
cp "$OUT_DIR/CHANGELOG.md" CHANGELOG.md && echo 'evil' > main.go && git add -A && git commit -qm "chore: release 0.2.0 (#21)"
reset_state "$(merge="$(git rev-parse HEAD)" pr release/next "$REPO" true)"
expect_fail "changes more than CHANGELOG.md: CHANGELOG.md main.go" env BEFORE="$before" SHA="$(git rev-parse HEAD)" "$root/scripts/release-tag.sh" check
git checkout -q -b edited "$before"
sed 's/^- A fix\.$/- A fix, reworded on the branch./' "$OUT_DIR/CHANGELOG.md" > CHANGELOG.md && git commit -qam "chore: release 0.2.0 (#21)"
expect_fail "not what the release PR for 0.2.0 makes" env BEFORE="$before" SHA="$(git rev-parse HEAD)" "$root/scripts/release-tag.sh" check
git checkout -q -b stale "$before"
sed -i 's/^- A fix\.$/- A fix.\n- Merged after the release PR was built./' CHANGELOG.md && git commit -qam "docs: entry"
before_stale="$(git rev-parse HEAD)"
cp "$OUT_DIR/CHANGELOG.md" CHANGELOG.md && git commit -qam "chore: release 0.2.0 (#21)"
expect_fail "not what the release PR for 0.2.0 makes" env BEFORE="$before_stale" SHA="$(git rev-parse HEAD)" "$root/scripts/release-tag.sh" check
git checkout -q main
ok "check: a merge with other files, a hand-edited or a stale release CHANGELOG gets no tag"

reset_state
[ "$(BEFORE="$v010" SHA="$before" outputs "$root/scripts/release-tag.sh" check)" = "version=" ] || fail "check: ordinary"
[ "$(state '.calls | length')" = 0 ] || fail "check: ordinary push called the API"
[ "$(BEFORE=0000000000000000000000000000000000000000 SHA="$merge" outputs "$root/scripts/release-tag.sh" check)" = "version=" ] || fail "check: new branch"
[ "$(BEFORE='' SHA="$merge" outputs "$root/scripts/release-tag.sh" check)" = "version=" ] || fail "check: no before"
ok "check: an ordinary push, or one without a before, tags nothing"

# Two sections in one push (BEFORE at v0.1.0, a hand-edited extra section) is refused by tools/release.
git checkout -q -b two "$v010"
changelog "" "## [0.3.0] - 2027-01-03"$'\n\n'"- c"$'\n\n'"## [0.2.0] - 2027-01-02"$'\n\n'"- b"$'\n\n' 0.3.0 \
  "[0.3.0]: $B/compare/v0.2.0...v0.3.0"$'\n'"[0.2.0]: $B/compare/v0.1.0...v0.2.0"$'\n' > CHANGELOG.md
git commit -qam two
expect_fail "more than the section" env BEFORE="$v010" SHA="$(git rev-parse HEAD)" "$root/scripts/release-tag.sh" check
git checkout -q main
ok "check: a push adding two sections fails"

# The merge is in, the tag isn't yet (its job is running or failed): a new Unreleased entry opens no release PR.
git checkout -q -b untagged "$merge"
sed -i 's/^## \[Unreleased\]$/## [Unreleased]\n\n- Next./' CHANGELOG.md && git commit -qam "docs: next entry"
[ "$(outputs "$root/scripts/release-pr.sh" plan)" = "version=" ] || fail "plan before the tag"
git tag v0.2.0 "$merge"
[ "$(outputs "$root/scripts/release-pr.sh" plan | head -1)" = "version=0.2.1" ] || fail "plan after the tag"
git tag -d v0.2.0 >/dev/null && git checkout -q main
ok "plan: no release PR while the latest release is untagged, one once it is"

reset_state "{\"refs\": {\"refs/tags/v0.1.0\": \"$v010\"}}"
VERSION=0.2.0 SHA="$merge" "$root/scripts/release-tag.sh" create >/dev/null
[ "$(state '.refs["refs/tags/v0.2.0"]')" = "$merge" ] || fail "create"
VERSION=0.2.0 SHA="$merge" "$root/scripts/release-tag.sh" create >/dev/null
[ "$(state '[.calls[] | select(.api == "POST")] | length')" = 1 ] || fail "create: re-run posted again"
expect_fail "already exists on $merge, not on $v010" env VERSION=0.2.0 SHA="$v010" "$root/scripts/release-tag.sh" create
ok "create: tags the merge; a re-run is a no-op; a tag elsewhere fails"

# ---------------------------------------------------------------- upload-release.sh
# From the throwaway repository: upload-release.sh reads the checkout's tags to decide "latest".
cd "$repo"
project=terraform-provider-authproxy
make_dist() { # make_dist <version>
  rm -rf "$tmp/dist" && mkdir -p "$tmp/dist"
  printf '{"version": "%s"}\n' "$1" > "$tmp/dist/metadata.json"
  for p in darwin_amd64 darwin_arm64 freebsd_amd64 freebsd_arm64 linux_amd64 linux_arm64 windows_amd64 windows_arm64; do
    head -c "$((RANDOM + 100))" /dev/urandom > "$tmp/dist/${project}_${1}_${p}.zip"
  done
  echo sums > "$tmp/dist/${project}_${1}_SHA256SUMS"
  echo sig > "$tmp/dist/${project}_${1}_SHA256SUMS.sig"
}
printf 'First release.\n\n### Added\n\n- Everything.\n' > "$tmp/notes.md"
export RELEASE_NOTES_FILE="$tmp/notes.md" GITHUB_REPOSITORY="$REPO"
upload() { GITHUB_REF_NAME="$1" "$root/scripts/upload-release.sh" "$tmp/dist"; }

make_dist 0.2.0
reset_state "{\"refs\": {\"refs/tags/v0.2.0\": \"$merge\"}}"
upload v0.2.0 >/dev/null
[ "$(state '.releases | length')" = 1 ] || fail "upload: release count"
[ "$(state '.releases[0] | [.draft, .prerelease, .latest] | map(tostring) | join(",")')" = "false,false,true" ] || fail "upload: published latest"
[ "$(state '.releases[0].notes')" = "$(cat "$tmp/notes.md")" ] || fail "upload: notes"
[ "$(state '.releases[0].assets | length')" = 11 ] || fail "upload: assets"
[ "$(state '[.calls[] | select(.release == "create")][0].args | index("--draft") != null')" = true ] || fail "upload: not created as a draft"
ok "upload: draft created, assets checked, published as latest with the CHANGELOG notes"

expect_fail "a published release for v0.2.0 already exists" upload v0.2.0
[ "$(state '[.calls[] | select(.release == "delete" or .release == "edit")] | length')" = 1 ] || fail "upload: touched the published release"
ok "upload: a published release is never touched"

reset_state "{\"refs\": {\"refs/tags/v0.2.0\": \"$merge\"}, \"releases\": [{\"id\": 7, \"tag\": \"v0.2.0\", \"draft\": true, \"prerelease\": false, \"latest\": false, \"notes\": \"old\", \"assets\": []}]}"
upload v0.2.0 >/dev/null
[ "$(state '.releases | length')" = 1 ] && [ "$(state '.releases[0].id')" != 7 ] && [ "$(state '.releases[0].draft')" = false ] || fail "upload: draft replaced"
ok "upload: an earlier run's draft is replaced"

make_dist 0.3.0-rc.1
reset_state "{\"refs\": {\"refs/tags/v0.3.0-rc.1\": \"$merge\"}}"
upload v0.3.0-rc.1 >/dev/null
[ "$(state '.releases[0] | [.draft, .prerelease, .latest] | map(tostring) | join(",")')" = "false,true,false" ] || fail "upload: pre-release"
ok "upload: a pre-release is published as a pre-release, not latest"

make_dist 0.2.0
for knob in tamper_digest:"the draft's digest is" tamper_size:"bytes, not" drop_asset:"the draft lacks" extra_asset:"the draft holds other assets"; do
  name="${knob%%:*}" want="${knob#*:}"
  asset="${project}_0.2.0_linux_amd64.zip"; [ "$name" = extra_asset ] && asset=surprise.txt
  reset_state "{\"refs\": {\"refs/tags/v0.2.0\": \"$merge\"}, \"knobs\": {\"$name\": \"$asset\"}}"
  expect_fail "$want" upload v0.2.0
  [ "$(state '.releases[0].draft')" = true ] || fail "upload ($name): published anyway"
done
ok "upload: a wrong digest, size, a missing or an extra asset leaves the draft unpublished"

reset_state "{\"refs\": {\"refs/tags/v0.2.0\": \"$merge\"}, \"knobs\": {\"no_digest\": true}}"
expect_fail "GitHub reports no digest" upload v0.2.0
[ "$(state '.releases[0].draft')" = true ] || fail "upload: published without digests"
ok "upload: an asset without a digest from GitHub leaves the draft unpublished"

# A patch of an older line is published, not marked latest; the highest final version is.
git tag v0.3.0 "$merge" && git tag v0.4.0-rc.1 "$merge"
make_dist 0.2.1
reset_state "{\"refs\": {\"refs/tags/v0.2.1\": \"$merge\"}}"
upload v0.2.1 >/dev/null
[ "$(state '.releases[0] | [.draft, .latest] | map(tostring) | join(",")')" = "false,false" ] || fail "upload: an older line marked latest"
[ "$(state '[.calls[] | select(.release == "edit")][0].args | index("--latest=false") != null')" = true ] || fail "upload: --latest=false"
make_dist 0.3.1
reset_state "{\"refs\": {\"refs/tags/v0.3.1\": \"$merge\"}}"
git tag v0.3.1 "$merge"
upload v0.3.1 >/dev/null
[ "$(state '.releases[0].latest')" = true ] || fail "upload: the highest version not latest"
git tag -d v0.3.0 v0.3.1 v0.4.0-rc.1 >/dev/null
make_dist 0.2.0
ok "upload: latest only for the highest final version (a pre-release tag doesn't count)"

reset_state "{\"refs\": {\"refs/tags/v0.2.0\": \"$merge\"}}"
: > "$tmp/empty.md"
expect_fail "RELEASE_NOTES_FILE is not set or empty" env RELEASE_NOTES_FILE="$tmp/empty.md" GITHUB_REF_NAME=v0.2.0 "$root/scripts/upload-release.sh" "$tmp/dist"
expect_fail "not the tag v0.2.1" env GITHUB_REF_NAME=v0.2.1 "$root/scripts/upload-release.sh" "$tmp/dist"
[ "$(state '.calls | length')" = 0 ] || fail "upload: called GitHub before its checks"
ok "upload: no notes or another tag fails before any call"

echo "PASS: $passed"
