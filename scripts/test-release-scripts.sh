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
export REPO=getauthproxy/terraform-provider-authproxy RELEASE_BRANCH=release/next FAKE_GH_STATE="$tmp/state.json"
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.com GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.com
unset GITHUB_OUTPUT

passed=0
fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { passed=$((passed + 1)); echo "ok - $*"; }
state() { jq -r "$1" "$FAKE_GH_STATE"; }
reset_state() { # reset_state [json merged into the empty state]
  jq -n --arg repo "$REPO" --argjson extra "${1:-{\}}" \
    '{repo: $repo, refs: {}, commit_pulls: {}, pulls: [], contents: [], releases: [], calls: [], knobs: {}} * $extra' \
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
[ "$got" = $'version=0.1.1\nwhy=from the Conventional Commit titles since v0.1.0\nlatest=0.1.0' ] || fail "plan fix: $got"
grep -q '^## \[0.1.1\] - 2027-01-02$' "$OUT_DIR/CHANGELOG.md" || fail "plan fix: no 0.1.1 section"
grep -q "^\[0.1.1\]: $B/compare/v0.1.0...v0.1.1$" "$OUT_DIR/CHANGELOG.md" || fail "plan fix: no compare link"
ok "plan: fixes only → 0.1.1, CHANGELOG prepared"

echo y > b && git add b && git commit -qm "feat(site): a feature (#20)"
[ "$(outputs "$root/scripts/release-pr.sh" plan | head -1)" = "version=0.2.0" ] || fail "plan feat"
ok "plan: a feat → 0.2.0"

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
reset_state "{\"refs\": {\"refs/heads/main\": \"$head_sha\"}}"
VERSION=0.2.0 WHY="from the Conventional Commit titles since v0.1.0" LATEST=0.1.0 SHA="$head_sha" \
  "$root/scripts/release-pr.sh" push >/dev/null
[ "$(state '.contents | length')" = 1 ] || fail "push: contents calls"
[ "$(state '.contents[0].branch')" = release/next ] || fail "push: branch"
[ "$(state '.contents[0].message')" = "chore: release 0.2.0" ] || fail "push: message"
[ "$(state '.contents[0].sha')" = "$(git rev-parse HEAD:CHANGELOG.md)" ] || fail "push: blob sha"
[ "$(state '.contents[0].content')" = "$(cat "$OUT_DIR/CHANGELOG.md")" ] || fail "push: content"
[ "$(state '[.calls[] | select(.api == "POST" and .path == "repos/\(env.REPO)/git/refs")] | .[0].fields.ref')" = refs/heads/release/next ] || fail "push: branch creation"
[ "$(state '[.calls[] | select(.path == "repos/\(env.REPO)/git/refs")] | .[0].fields.sha')" = "$head_sha" ] || fail "push: branch from main"
[ "$(state '.pulls | length')" = 1 ] || fail "push: PR count"
[ "$(state '.pulls[0].title')" = "chore: release 0.2.0" ] || fail "push: PR title"
[ "$(state '.pulls[0].head + ">" + .pulls[0].base')" = "release/next>main" ] || fail "push: PR branches"
body="$(state '.pulls[0].body')"
for want in "Releases **0.2.0**" "## [0.2.0] - 2027-01-02" "contract run is green" "required-operations.json" \
  "compare/v0.1.0...$head_sha" "### Fixed" "- A fix."; do
  [[ "$body" == *"$want"* ]] || fail "push: PR body lacks '$want'"
done
ok "push: branch created from main, signed commit through the contents API, PR opened with the notes"

# A later push to main: the branch is reset to it and the open PR updated, not a second one.
echo z > c && git add c && git commit -qm "feat!: drop a field"
"$root/scripts/release-pr.sh" plan >/dev/null
head2="$(git rev-parse HEAD)"
VERSION=0.2.0 WHY=w LATEST=0.1.0 SHA="$head2" "$root/scripts/release-pr.sh" push >/dev/null
[ "$(state '[.calls[] | select(.api == "PATCH" and (.path | endswith("git/refs/heads/release/next")))] | .[0].fields.sha')" = "$head2" ] || fail "push 2: reset"
[ "$(state '[.calls[] | select(.api == "PATCH" and (.path | endswith("git/refs/heads/release/next")))] | .[0].fields.force')" = true ] || fail "push 2: force"
[ "$(state '.pulls | length')" = 1 ] || fail "push 2: a second PR"
[ "$(state '[.calls[] | select(.api == "PATCH" and (.path | endswith("/pulls/1")))] | length')" = 1 ] || fail "push 2: PR not updated"
[ "$(state '.contents | length')" = 2 ] || fail "push 2: no new commit"
ok "push: an existing branch is reset to main (force) and the open PR updated"

rm "$OUT_DIR/CHANGELOG.md"
expect_fail "run plan first" env VERSION=0.2.0 WHY=w LATEST=0.1.0 SHA="$head2" "$root/scripts/release-pr.sh" push
ok "push: refuses without plan's CHANGELOG"

# ---------------------------------------------------------------- the merge: release-tag.sh check / create
before="$(git rev-parse HEAD)"
"$root/scripts/release-pr.sh" plan >/dev/null
cp "$OUT_DIR/CHANGELOG.md" CHANGELOG.md && git commit -qam "chore: release 0.2.0 (#21)"
merge="$(git rev-parse HEAD)"
pr() { # pr <head ref> <head repo> <merged?>
  jq -n --arg sha "$merge" --arg ref "$1" --arg repo "$2" --argjson merged "$3" \
    '{commit_pulls: {($sha): [{number: 21, merged_at: (if $merged then "2027-01-02T10:00:00Z" else null end),
      merge_commit_sha: $sha, base: {ref: "main"}, head: {ref: $ref, repo: {full_name: $repo}}}]}}'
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
cd "$root"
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
upload() { GITHUB_REF_NAME="$1" scripts/upload-release.sh "$tmp/dist"; }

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
upload v0.2.0 >/dev/null
[ "$(state '.releases[0].draft')" = false ] || fail "upload: no digest"
ok "upload: without digests from GitHub, names and sizes are compared"

reset_state "{\"refs\": {\"refs/tags/v0.2.0\": \"$merge\"}}"
: > "$tmp/empty.md"
expect_fail "RELEASE_NOTES_FILE is not set or empty" env RELEASE_NOTES_FILE="$tmp/empty.md" GITHUB_REF_NAME=v0.2.0 scripts/upload-release.sh "$tmp/dist"
expect_fail "not the tag v0.2.1" env GITHUB_REF_NAME=v0.2.1 scripts/upload-release.sh "$tmp/dist"
[ "$(state '.calls | length')" = 0 ] || fail "upload: called GitHub before its checks"
ok "upload: no notes or another tag fails before any call"

echo "PASS: $passed"
