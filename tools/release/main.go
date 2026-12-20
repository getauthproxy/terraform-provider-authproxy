// Command release reads and writes CHANGELOG.md for the release workflows (.github/workflows/release-pr.yml and
// release.yml). Standard library only; run with `go run ./tools/release <command>`.
//
//	latest      [-file F]                     the newest released version ("" when none)
//	unreleased  [-file F]                     the entries under "## [Unreleased]"
//	notes       -version V [-file F]          a released version's section (the GitHub release notes)
//	next        -current V                    the next version, from Conventional Commit subjects on stdin
//	prepare     -version V -date D [-file F]  CHANGELOG.md with Unreleased moved under "## [V] - D", to stdout
//	introduced  -before F [-file F]           the version a commit released: the section it added ("" if none)
//
// -file defaults to CHANGELOG.md; "-" reads stdin.
package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
)

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "release:", err)
		os.Exit(1)
	}
}

func run(args []string, stdin io.Reader, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: release latest|unreleased|notes|next|prepare|introduced [flags]")
	}
	cmd, args := args[0], args[1:]
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	file := fs.String("file", "CHANGELOG.md", `the changelog ("-" for stdin)`)
	ver := fs.String("version", "", "the version, without the leading v")
	date := fs.String("date", "", "the release date, YYYY-MM-DD")
	current := fs.String("current", "", "the current version, without the leading v")
	before := fs.String("before", "", "the changelog before the commit")
	if err := fs.Parse(args); err != nil {
		return fmt.Errorf("%s: %w", cmd, err)
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("%s: unexpected argument %q", cmd, fs.Arg(0))
	}
	load := func(path string) (*changelog, error) {
		var b []byte
		var err error
		if path == "-" {
			b, err = io.ReadAll(stdin)
		} else {
			b, err = os.ReadFile(path)
		}
		if err != nil {
			return nil, err
		}
		c, err := parseChangelog(string(b))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		return c, nil
	}
	println := func(s string) error {
		if s == "" {
			return nil
		}
		_, err := fmt.Fprintln(stdout, s)
		return err
	}

	switch cmd {
	case "latest", "unreleased":
		c, err := load(*file)
		if err != nil {
			return err
		}
		if cmd == "latest" {
			return println(c.Latest())
		}
		return println(c.Unreleased())
	case "notes":
		if *ver == "" {
			return errors.New("notes: -version is required")
		}
		c, err := load(*file)
		if err != nil {
			return err
		}
		n, err := c.Notes(*ver)
		if err != nil {
			return err
		}
		return println(n)
	case "next":
		if *current == "" {
			return errors.New("next: -current is required")
		}
		var subjects []string
		sc := bufio.NewScanner(stdin)
		for sc.Scan() {
			if s := strings.TrimSpace(sc.Text()); s != "" {
				subjects = append(subjects, s)
			}
		}
		if err := sc.Err(); err != nil {
			return err
		}
		n, err := NextVersion(*current, subjects)
		if err != nil {
			return err
		}
		return println(n)
	case "prepare":
		if *ver == "" || *date == "" {
			return errors.New("prepare: -version and -date are required")
		}
		c, err := load(*file)
		if err != nil {
			return err
		}
		out, err := c.Prepare(*ver, *date)
		if err != nil {
			return err
		}
		_, err = io.WriteString(stdout, out)
		return err
	case "introduced":
		if *before == "" {
			return errors.New("introduced: -before is required")
		}
		if *before == "-" && *file == "-" {
			return errors.New("introduced: only one of -before and -file can be stdin")
		}
		b, err := load(*before)
		if err != nil {
			return err
		}
		a, err := load(*file)
		if err != nil {
			return err
		}
		v, err := Introduced(b, a)
		if err != nil {
			return err
		}
		return println(v)
	}
	return fmt.Errorf("unknown command %q", cmd)
}
