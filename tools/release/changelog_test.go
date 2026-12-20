package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const base = "https://github.com/getauthproxy/terraform-provider-authproxy"

// first is CHANGELOG.md before any release.
const first = `# Changelog

Intro.

## [Unreleased]

### Added

- The provider.

[Unreleased]: ` + base + `/compare/v0.0.0...HEAD
`

// one is CHANGELOG.md as released at 0.1.0, with new entries under Unreleased.
const one = `# Changelog

Intro.

## [Unreleased]

### Fixed

- A fix.

## [0.1.0] - 2026-12-20

First release.

### Added

- Everything.

[Unreleased]: ` + base + `/compare/v0.1.0...HEAD
[0.1.0]: ` + base + `/releases/tag/v0.1.0
`

const onePrepared = `# Changelog

Intro.

## [Unreleased]

## [0.1.1] - 2026-12-21

### Fixed

- A fix.

## [0.1.0] - 2026-12-20

First release.

### Added

- Everything.

[Unreleased]: ` + base + `/compare/v0.1.1...HEAD
[0.1.1]: ` + base + `/compare/v0.1.0...v0.1.1
[0.1.0]: ` + base + `/releases/tag/v0.1.0
`

func mustParse(t *testing.T, s string) *changelog {
	t.Helper()
	c, err := parseChangelog(s)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return c
}

func TestPrepare(t *testing.T) {
	got, err := mustParse(t, one).Prepare("0.1.1", "2026-12-21")
	if err != nil {
		t.Fatal(err)
	}
	if got != onePrepared {
		t.Fatalf("prepared CHANGELOG:\n%s\nwant:\n%s", got, onePrepared)
	}
	// Idempotent in the sense that matters: the prepared file has nothing left to release.
	if _, err := mustParse(t, got).Prepare("0.1.2", "2026-12-22"); err == nil || !strings.Contains(err.Error(), "nothing under") {
		t.Fatalf("second prepare: %v", err)
	}
}

func TestPrepareFirstRelease(t *testing.T) {
	// Before any release, the [Unreleased] link may compare from anything; the new version links to its tag.
	got, err := mustParse(t, first).Prepare("0.1.0", "2026-12-20")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"## [Unreleased]\n\n## [0.1.0] - 2026-12-20\n\n### Added\n\n- The provider.\n\n[Unreleased]",
		"[Unreleased]: " + base + "/compare/v0.1.0...HEAD\n[0.1.0]: " + base + "/releases/tag/v0.1.0\n",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in:\n%s", want, got)
		}
	}
}

func TestPrepareRefuses(t *testing.T) {
	cases := []struct {
		name, text, version, date, want string
	}{
		{"not newer", one, "0.1.0", "2026-12-21", "not newer"},
		{"older", one, "0.0.9", "2026-12-21", "not newer"},
		{"pre-release", one, "0.2.0-rc.1", "2026-12-21", "final versions only"},
		{"leading v", one, "v0.2.0", "2026-12-21", "not a version"},
		{"bad date", one, "0.2.0", "21/12/2026", "not YYYY-MM-DD"},
		{"empty unreleased", onePrepared, "0.1.2", "2026-12-21", "nothing under"},
		{"no unreleased link", strings.Replace(one, "[Unreleased]: "+base+"/compare/v0.1.0...HEAD\n", "", 1), "0.1.1", "2026-12-21", "no \"[Unreleased]:"},
		{"stale unreleased link", strings.Replace(one, "compare/v0.1.0...HEAD", "compare/v0.0.9...HEAD", 1), "0.1.1", "2026-12-21", "not from the latest release v0.1.0"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := mustParse(t, tc.text).Prepare(tc.version, tc.date)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

func TestParseRefuses(t *testing.T) {
	cases := []struct{ name, text, want string }{
		{"no unreleased", "# Changelog\n\n## [0.1.0] - 2026-12-20\n\n- x\n", "no \"## [Unreleased]\""},
		{"unreleased after a release", "## [0.1.0] - 2026-12-20\n\n## [Unreleased]\n", "must come before"},
		{"two unreleased", "## [Unreleased]\n\n## [Unreleased]\n", "two"},
		{"stray heading", "## [Unreleased]\n\n## Notes\n", "neither"},
		{"heading without date", "## [Unreleased]\n\n## [0.1.0]\n", "neither"},
		{"bad version", "## [Unreleased]\n\n## [0.1] - 2026-12-20\n", "not a version"},
		{"out of order", "## [Unreleased]\n\n## [0.1.0] - 2026-12-20\n\n## [0.2.0] - 2026-12-21\n", "newest first"},
		{"duplicate", "## [Unreleased]\n\n## [0.1.0] - 2026-12-20\n\n## [0.1.0] - 2026-12-20\n", "twice"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseChangelog(tc.text)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

func TestReaders(t *testing.T) {
	c := mustParse(t, one)
	if c.Latest() != "0.1.0" {
		t.Fatalf("Latest = %q", c.Latest())
	}
	if c.Unreleased() != "### Fixed\n\n- A fix." {
		t.Fatalf("Unreleased = %q", c.Unreleased())
	}
	n, err := c.Notes("0.1.0")
	if err != nil || n != "First release.\n\n### Added\n\n- Everything." {
		t.Fatalf("Notes = %q, %v", n, err)
	}
	if _, err := c.Notes("0.2.0"); err == nil {
		t.Fatal("Notes of a missing version: no error")
	}
	if _, err := mustParse(t, "## [Unreleased]\n\n## [0.1.0] - 2026-12-20\n\n[0.1.0]: x\n").Notes("0.1.0"); err == nil {
		t.Fatal("Notes of an empty section: no error")
	}
	if l := mustParse(t, first).Latest(); l != "" {
		t.Fatalf("Latest before any release = %q", l)
	}
}

func TestIntroduced(t *testing.T) {
	cases := []struct {
		name, before, after, want, err string
	}{
		{"the release PR merge", one, onePrepared, "0.1.1", ""},
		{"an ordinary commit", one, strings.Replace(one, "- A fix.", "- A fix.\n- Another.", 1), "", ""},
		{"the first release", first, mustPrepare(t, first, "0.1.0"), "0.1.0", ""},
		{"a release removed", onePrepared, one, "", "went from 0.1.1 to 0.1.0"},
		{"every release removed", one, first, "", "removes the release"},
		{"two sections at once", one, mustPrepare(t, onePreparedWithEntry(), "0.1.2"), "", "more than the section"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Introduced(mustParse(t, tc.before), mustParse(t, tc.after))
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("err = %v, want it to contain %q", err, tc.err)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("Introduced = %q, %v; want %q", got, err, tc.want)
			}
		})
	}
}

func TestVerifyRelease(t *testing.T) {
	got, err := VerifyRelease(one, onePrepared)
	if err != nil || got != "0.1.1" {
		t.Fatalf("the release PR's own CHANGELOG: %q, %v", got, err)
	}
	if got, err := VerifyRelease(one, strings.Replace(one, "- A fix.", "- A fix.\n- More.", 1)); err != nil || got != "" {
		t.Fatalf("an ordinary change: %q, %v", got, err)
	}
	refused := map[string]struct{ before, after, want string }{
		"notes edited on the branch": {one, strings.Replace(onePrepared, "- A fix.", "- A fix, reworded.", 1), "not what the release PR"},
		"an entry dropped":           {strings.Replace(one, "- A fix.", "- A fix.\n- A second fix.", 1), onePrepared, "not what the release PR"},
		"built from an older main": {strings.Replace(one, "- A fix.", "- A fix.\n- Merged after the PR was built.", 1),
			strings.Replace(onePrepared, "- A fix.", "- A fix.\n- Merged after the PR was built.", 1) + "\n", "not what the release PR"},
		"a link changed":                {one, strings.Replace(onePrepared, "compare/v0.1.0...v0.1.1", "compare/v0.0.1...v0.1.1", 1), "not what the release PR"},
		"before has nothing to release": {onePrepared, mustPrepare(t, onePreparedWithEntry(), "0.1.2"), "can't release 0.1.2"},
		"two sections":                  {one, mustPrepare(t, onePreparedWithEntry(), "0.1.2"), "more than the section"},
		"bad before":                    {"no heading", onePrepared, "before:"},
		"bad after":                     {one, "no heading", "after:"},
	}
	for name, tc := range refused {
		t.Run(name, func(t *testing.T) {
			_, err := VerifyRelease(tc.before, tc.after)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

func onePreparedWithEntry() string {
	return strings.Replace(onePrepared, "## [Unreleased]\n", "## [Unreleased]\n\n- More.\n", 1)
}

func mustPrepare(t *testing.T, text, v string) string {
	t.Helper()
	out, err := mustParse(t, text).Prepare(v, "2026-12-21")
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestNextVersion(t *testing.T) {
	cases := []struct {
		current  string
		subjects []string
		want     string
	}{
		{"0.1.0", []string{"fix: a"}, "0.1.1"},
		{"0.1.0", []string{"docs: a", "chore(deps): b"}, "0.1.1"},
		{"0.1.0", nil, "0.1.1"},
		{"0.1.3", []string{"fix: a", "feat(site): b"}, "0.2.0"},
		{"0.1.3", []string{"fix!: a"}, "0.2.0"},
		{"0.1.3", []string{"refactor(client)!: a"}, "0.2.0"},
		{"1.2.3", []string{"fix: a"}, "1.2.4"},
		{"1.2.3", []string{"feat: a", "fix: b"}, "1.3.0"},
		{"1.2.3", []string{"feat!: a"}, "2.0.0"},
		{"1.2.3", []string{"Feat: capitalised"}, "1.3.0"},
		{"1.2.3", []string{"not conventional at all", "feature: no"}, "1.2.4"},
		{"1.2.3", []string{"feat:no space"}, "1.2.4"},
		{"1.2.3", []string{"fix: a\n\nBREAKING CHANGE: the id format changed"}, "2.0.0"},
		{"1.2.3", []string{"fix: a\n\nBREAKING-CHANGE: x"}, "2.0.0"},
		{"0.4.1", []string{"fix(client): a\r\n\r\nBREAKING CHANGE: x\r\n"}, "0.5.0"},
		{"1.2.3", []string{"fix: a\n\nSee BREAKING CHANGE: quoted, not a footer"}, "1.2.4"},
		{"1.2.3", []string{"BREAKING CHANGE: a subject is not a footer"}, "1.2.4"},
	}
	for _, tc := range cases {
		got, err := NextVersion(tc.current, tc.subjects)
		if err != nil || got != tc.want {
			t.Errorf("NextVersion(%s, %q) = %q, %v; want %s", tc.current, tc.subjects, got, err, tc.want)
		}
	}
	if _, err := NextVersion("0.2.0-rc.1", nil); err == nil {
		t.Error("NextVersion from a pre-release: no error")
	}
}

func TestCompareVersions(t *testing.T) {
	// SemVer 2.0.0 §11's example, in order.
	order := []string{"1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0-beta.2",
		"1.0.0-beta.11", "1.0.0-rc.1", "1.0.0", "1.0.1", "1.1.0", "2.0.0", "10.0.0"}
	for i := range order {
		for j := range order {
			a, _ := parseVersion(order[i])
			b, _ := parseVersion(order[j])
			if got, want := compareVersions(a, b), sign(i-j); got != want {
				t.Errorf("compare(%s, %s) = %d, want %d", order[i], order[j], got, want)
			}
		}
	}
}

// The repository's own CHANGELOG.md must stay readable by the release workflows.
func TestRepositoryChangelog(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "CHANGELOG.md"))
	if err != nil {
		t.Fatal(err)
	}
	c := mustParse(t, string(b))
	if c.Latest() == "" {
		t.Fatal("CHANGELOG.md lists no release")
	}
	if _, err := c.Notes(c.Latest()); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(b, []byte("[Unreleased]: "+base+"/compare/v"+c.Latest()+"...HEAD")) {
		t.Fatalf("the [Unreleased] link does not compare from v%s", c.Latest())
	}
}

func TestRun(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "CHANGELOG.md")
	if err := os.WriteFile(path, []byte(one), 0o600); err != nil {
		t.Fatal(err)
	}
	before := filepath.Join(dir, "before.md")
	if err := os.WriteFile(before, []byte(one), 0o600); err != nil {
		t.Fatal(err)
	}
	call := func(stdin string, args ...string) (string, error) {
		var out bytes.Buffer
		err := run(args, strings.NewReader(stdin), &out)
		return out.String(), err
	}
	for _, tc := range []struct {
		stdin string
		args  []string
		want  string
	}{
		{"", []string{"latest", "-file", path}, "0.1.0\n"},
		{one, []string{"latest", "-file", "-"}, "0.1.0\n"},
		{"", []string{"unreleased", "-file", path}, "### Fixed\n\n- A fix.\n"},
		{"", []string{"notes", "-version", "0.1.0", "-file", path}, "First release.\n\n### Added\n\n- Everything.\n"},
		{"fix: a\n\nbody\x00\nfeat: b\n\x00", []string{"next", "-current", "0.1.0"}, "0.2.0\n"},
		{"fix: a\n\nfeat: b in the body\n", []string{"next", "-current", "0.1.0"}, "0.1.1\n"},
		{"", []string{"prepare", "-version", "0.1.1", "-date", "2026-12-21", "-file", path}, onePrepared},
		{"", []string{"introduced", "-before", before, "-file", path}, ""},
		{onePrepared, []string{"introduced", "-before", before, "-file", "-"}, "0.1.1\n"},
	} {
		got, err := call(tc.stdin, tc.args...)
		if err != nil || got != tc.want {
			t.Errorf("run %q = %q, %v; want %q", tc.args, got, err, tc.want)
		}
	}
	for _, args := range [][]string{
		nil,
		{"nope"},
		{"notes", "-file", path},
		{"next"},
		{"prepare", "-version", "0.1.1", "-file", path},
		{"introduced", "-file", path},
		{"introduced", "-before", "-", "-file", "-"},
		{"latest", "-file", filepath.Join(dir, "missing.md")},
		{"latest", "extra"},
		{"latest", "-bogus"},
	} {
		if _, err := call("", args...); err == nil {
			t.Errorf("run %q: no error", args)
		}
	}
}
