package main

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// The CHANGELOG.md layout this tool reads and writes (Keep a Changelog):
//
//	## [Unreleased]
//
//	<entries>
//
//	## [0.2.0] - 2027-01-10
//	...
//	[Unreleased]: https://github.com/<owner>/<repo>/compare/v0.2.0...HEAD
//	[0.2.0]: https://github.com/<owner>/<repo>/compare/v0.1.0...v0.2.0
//	[0.1.0]: https://github.com/<owner>/<repo>/releases/tag/v0.1.0

var (
	unreleasedHeading = regexp.MustCompile(`^## \[Unreleased\]\s*$`)
	releaseHeading    = regexp.MustCompile(`^## \[([^\]]+)\] - (\d{4}-\d{2}-\d{2})\s*$`)
	anyLevel2         = regexp.MustCompile(`^## `)
	unreleasedLink    = regexp.MustCompile(`^\[Unreleased\]: (https://\S+)/compare/(\S+)\.\.\.HEAD\s*$`)
	dateRe            = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
)

type release struct {
	version string
	line    int // index of the heading line
}

type changelog struct {
	lines      []string
	unreleased int // index of the "## [Unreleased]" line
	releases   []release
}

func parseChangelog(text string) (*changelog, error) {
	c := &changelog{lines: strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n"), unreleased: -1}
	for i, l := range c.lines {
		switch {
		case unreleasedHeading.MatchString(l):
			if c.unreleased >= 0 {
				return nil, errors.New("two \"## [Unreleased]\" headings")
			}
			if len(c.releases) > 0 {
				return nil, errors.New("\"## [Unreleased]\" must come before every release")
			}
			c.unreleased = i
		case releaseHeading.MatchString(l):
			m := releaseHeading.FindStringSubmatch(l)
			if _, err := parseVersion(m[1]); err != nil {
				return nil, fmt.Errorf("line %d: %w", i+1, err)
			}
			for _, r := range c.releases {
				if r.version == m[1] {
					return nil, fmt.Errorf("line %d: %s is listed twice", i+1, m[1])
				}
			}
			c.releases = append(c.releases, release{version: m[1], line: i})
		case anyLevel2.MatchString(l):
			return nil, fmt.Errorf("line %d: a level-2 heading that is neither \"## [Unreleased]\" nor \"## [X.Y.Z] - YYYY-MM-DD\": %q", i+1, l)
		}
	}
	if c.unreleased < 0 {
		return nil, errors.New("no \"## [Unreleased]\" heading")
	}
	// Newest first: each release is older than the one above it.
	for i := 1; i < len(c.releases); i++ {
		a, _ := parseVersion(c.releases[i-1].version)
		b, _ := parseVersion(c.releases[i].version)
		if compareVersions(a, b) <= 0 {
			return nil, fmt.Errorf("%s is listed above %s: newest first", c.releases[i-1].version, c.releases[i].version)
		}
	}
	return c, nil
}

// sectionEnd is the index of the first line after the section whose heading is at line start: the next level-2
// heading, or the first link reference definition at the bottom, or the end.
func (c *changelog) sectionEnd(start int) int {
	for i := start + 1; i < len(c.lines); i++ {
		if anyLevel2.MatchString(c.lines[i]) || isLinkDefinition(c.lines[i]) {
			return i
		}
	}
	return len(c.lines)
}

var linkDefinition = regexp.MustCompile(`^\[[^\]]+\]: \S+`)

func isLinkDefinition(l string) bool { return linkDefinition.MatchString(l) }

func (c *changelog) body(start int) string {
	return strings.Trim(strings.Join(c.lines[start+1:c.sectionEnd(start)], "\n"), "\n ")
}

// Latest is the newest released version, or "" when nothing has been released.
func (c *changelog) Latest() string {
	if len(c.releases) == 0 {
		return ""
	}
	return c.releases[0].version
}

// Unreleased is the text under "## [Unreleased]", trimmed.
func (c *changelog) Unreleased() string { return c.body(c.unreleased) }

// Notes is the text of a released version's section, trimmed.
func (c *changelog) Notes(version string) (string, error) {
	for _, r := range c.releases {
		if r.version == version {
			notes := c.body(r.line)
			if notes == "" {
				return "", fmt.Errorf("the section for %s is empty", version)
			}
			return notes, nil
		}
	}
	return "", fmt.Errorf("CHANGELOG.md has no \"## [%s] - YYYY-MM-DD\" section", version)
}

// Prepare moves the Unreleased entries under a new "## [version] - date" heading and updates the compare links.
func (c *changelog) Prepare(version, date string) (string, error) {
	v, err := parseVersion(version)
	if err != nil {
		return "", err
	}
	if v.pre != "" {
		return "", fmt.Errorf("%s: a release PR makes final versions only (a pre-release is tagged by hand)", version)
	}
	if !dateRe.MatchString(date) {
		return "", fmt.Errorf("date %q is not YYYY-MM-DD", date)
	}
	if latest := c.Latest(); latest != "" {
		l, _ := parseVersion(latest)
		if compareVersions(v, l) <= 0 {
			return "", fmt.Errorf("%s is not newer than the latest release %s", version, latest)
		}
	}
	entries := c.Unreleased()
	if entries == "" {
		return "", errors.New("nothing under \"## [Unreleased]\": nothing to release")
	}

	linkAt, base, from := -1, "", ""
	for i, l := range c.lines {
		if m := unreleasedLink.FindStringSubmatch(l); m != nil {
			if linkAt >= 0 {
				return "", errors.New("two [Unreleased] link definitions")
			}
			linkAt, base, from = i, m[1], m[2]
		}
	}
	if linkAt < 0 {
		return "", errors.New("no \"[Unreleased]: https://github.com/<owner>/<repo>/compare/<tag>...HEAD\" link definition")
	}
	if latest := c.Latest(); latest != "" && from != "v"+latest {
		return "", fmt.Errorf("the [Unreleased] link compares from %s, not from the latest release v%s", from, latest)
	}
	var versionLink string
	if c.Latest() == "" {
		versionLink = fmt.Sprintf("[%s]: %s/releases/tag/v%s", version, base, version)
	} else {
		versionLink = fmt.Sprintf("[%s]: %s/compare/v%s...v%s", version, base, c.Latest(), version)
	}

	end := c.sectionEnd(c.unreleased)
	var out []string
	out = append(out, c.lines[:c.unreleased+1]...)
	out = append(out, "", fmt.Sprintf("## [%s] - %s", version, date), "", entries, "")
	for i := end; i < len(c.lines); i++ {
		if i == linkAt {
			out = append(out, fmt.Sprintf("[Unreleased]: %s/compare/v%s...HEAD", base, version), versionLink)
			continue
		}
		out = append(out, c.lines[i])
	}
	result := strings.Join(out, "\n")
	// The result must read back as the release just made.
	check, err := parseChangelog(result)
	if err != nil {
		return "", fmt.Errorf("internal error, the prepared CHANGELOG does not parse: %w", err)
	}
	if check.Latest() != version || check.Unreleased() != "" {
		return "", errors.New("internal error, the prepared CHANGELOG does not read back")
	}
	return result, nil
}

// Introduced compares the CHANGELOG before and after a commit: the version whose section the commit added (the
// release PR's merge), "" when the latest release is unchanged, an error when the change is anything else.
func Introduced(before, after *changelog) (string, error) {
	if after.Latest() == before.Latest() {
		return "", nil
	}
	if after.Latest() == "" {
		return "", fmt.Errorf("the commit removes the release %s", before.Latest())
	}
	if before.Latest() != "" {
		a, _ := parseVersion(after.Latest())
		b, _ := parseVersion(before.Latest())
		if compareVersions(a, b) <= 0 {
			return "", fmt.Errorf("the latest release went from %s to %s", before.Latest(), after.Latest())
		}
		// Exactly one new section, on top of the ones that were there.
		if len(after.releases) != len(before.releases)+1 || after.releases[1].version != before.Latest() {
			return "", fmt.Errorf("the commit adds more than the section for %s", after.Latest())
		}
	} else if len(after.releases) != 1 {
		return "", errors.New("the commit adds more than one release section")
	}
	return after.Latest(), nil
}

// VerifyRelease is Introduced, made strict for the tag job: when the commit releases a version, the CHANGELOG after it
// must be exactly what Prepare makes from the one before it (same version, the heading's date), byte for byte. A
// release PR edited by hand, or built from an older main (a stale PR), is refused.
func VerifyRelease(beforeText, afterText string) (string, error) {
	before, err := parseChangelog(beforeText)
	if err != nil {
		return "", fmt.Errorf("before: %w", err)
	}
	after, err := parseChangelog(afterText)
	if err != nil {
		return "", fmt.Errorf("after: %w", err)
	}
	v, err := Introduced(before, after)
	if err != nil || v == "" {
		return v, err
	}
	date := releaseHeading.FindStringSubmatch(after.lines[after.releases[0].line])[2]
	want, err := before.Prepare(v, date)
	if err != nil {
		return "", fmt.Errorf("the CHANGELOG before the commit can't release %s: %w", v, err)
	}
	if want != afterText {
		return "", fmt.Errorf("CHANGELOG.md is not what the release PR for %s makes from the one before it (edited by hand, or built from an older main)", v)
	}
	return v, nil
}

type version struct {
	major, minor, patch int
	pre                 string
}

var semverRe = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-((?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*))?$`)

func parseVersion(s string) (version, error) {
	m := semverRe.FindStringSubmatch(s)
	if m == nil {
		return version{}, fmt.Errorf("%q is not a version (MAJOR.MINOR.PATCH[-pre-release], no leading v)", s)
	}
	var v version
	v.major, _ = strconv.Atoi(m[1])
	v.minor, _ = strconv.Atoi(m[2])
	v.patch, _ = strconv.Atoi(m[3])
	v.pre = m[4]
	return v, nil
}

func (v version) String() string {
	s := fmt.Sprintf("%d.%d.%d", v.major, v.minor, v.patch)
	if v.pre != "" {
		s += "-" + v.pre
	}
	return s
}

// compareVersions follows SemVer 2.0.0 precedence.
func compareVersions(a, b version) int {
	for _, d := range []int{a.major - b.major, a.minor - b.minor, a.patch - b.patch} {
		if d != 0 {
			return sign(d)
		}
	}
	switch {
	case a.pre == b.pre:
		return 0
	case a.pre == "":
		return 1
	case b.pre == "":
		return -1
	}
	ai, bi := strings.Split(a.pre, "."), strings.Split(b.pre, ".")
	for i := 0; i < len(ai) && i < len(bi); i++ {
		an, aerr := strconv.Atoi(ai[i])
		bn, berr := strconv.Atoi(bi[i])
		switch {
		case aerr == nil && berr == nil:
			if an != bn {
				return sign(an - bn)
			}
		case aerr == nil:
			return -1
		case berr == nil:
			return 1
		default:
			if c := strings.Compare(ai[i], bi[i]); c != 0 {
				return c
			}
		}
	}
	return sign(len(ai) - len(bi))
}

func sign(d int) int {
	switch {
	case d < 0:
		return -1
	case d > 0:
		return 1
	}
	return 0
}

var (
	conventional   = regexp.MustCompile(`^([A-Za-z]+)(\([^)]*\))?(!)?: `)
	breakingFooter = regexp.MustCompile(`^BREAKING[ -]CHANGE: `)
)

// NextVersion is the version after current given the commit messages merged since it (subject, then body), with the
// rules the CLI and the connector use (release-plz with features_always_increment_minor): a feat bumps the minor
// version; a breaking change (`!` after the type, or a `BREAKING CHANGE:` / `BREAKING-CHANGE:` footer) bumps the major
// from 1.0.0 and the minor below it (the move to 1.0 is a decision, not a commit); anything else bumps the patch.
func NextVersion(current string, messages []string) (string, error) {
	v, err := parseVersion(current)
	if err != nil {
		return "", err
	}
	if v.pre != "" {
		return "", fmt.Errorf("the current version %s is a pre-release: pass the version to release", current)
	}
	breaking, feat := false, false
	for _, msg := range messages {
		lines := strings.Split(strings.TrimSpace(msg), "\n")
		if m := conventional.FindStringSubmatch(strings.TrimSpace(lines[0])); m != nil {
			if m[3] == "!" {
				breaking = true
			}
			if strings.EqualFold(m[1], "feat") {
				feat = true
			}
		}
		for _, l := range lines[1:] {
			if breakingFooter.MatchString(strings.TrimRight(l, "\r")) {
				breaking = true
			}
		}
	}
	switch {
	case breaking && v.major > 0:
		v.major, v.minor, v.patch = v.major+1, 0, 0
	case breaking || feat:
		v.minor, v.patch = v.minor+1, 0
	default:
		v.patch++
	}
	return v.String(), nil
}
