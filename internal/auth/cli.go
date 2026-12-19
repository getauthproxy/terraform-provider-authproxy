// Package auth gets AuthProxy access tokens from the AuthProxy CLI (ADR-067 §8).
//
// The provider holds no credential of its own: no token argument, no token variable. The user signs in with
// `authproxy login` (device code), and the provider asks the CLI for a valid access token with
// `authproxy auth print-access-token --format json`, the way the gcloud CLI serves its provider. The CLI is the only
// writer of its credentials file: it refreshes under a lock, because AuthProxy revokes the whole sign-in when a
// refresh token is sent twice.
package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// MinCLIVersion is the first CLI release with `auth print-access-token`.
const MinCLIVersion = "0.5.0"

// refreshSkew: a token closer than this to its expiry is asked for again.
const refreshSkew = 60 * time.Second

// Token is what `authproxy auth print-access-token --format json` prints.
type Token struct {
	AccessToken string `json:"accessToken"`
	ExpiresAt   int64  `json:"expiresAt"` // epoch milliseconds
	Scope       string `json:"scope"`
	APIBase     string `json:"apiBase"`
	Environment string `json:"environment"`
	Profile     string `json:"profile"`
}

// CanWrite reports whether the sign-in may change configuration (`dashboard:write`).
func (t *Token) CanWrite() bool {
	for _, s := range strings.Fields(t.Scope) {
		if s == "dashboard:write" {
			return true
		}
	}
	return false
}

// RunResult is one run of the CLI.
type RunResult struct {
	Stdout   []byte
	Stderr   []byte
	ExitCode int
}

// Runner runs the CLI. Its error is for a CLI that could not be started; a non-zero exit is in RunResult.
type Runner func(ctx context.Context, path string, args []string) (RunResult, error)

// ExecRunner runs a real process.
func ExecRunner(ctx context.Context, path string, args []string) (RunResult, error) {
	cmd := exec.CommandContext(ctx, path, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return RunResult{Stdout: stdout.Bytes(), Stderr: stderr.Bytes(), ExitCode: exitErr.ExitCode()}, nil
	}
	if err != nil {
		return RunResult{}, err
	}
	return RunResult{Stdout: stdout.Bytes(), Stderr: stderr.Bytes()}, nil
}

// Source hands out access tokens from the CLI, caching one until it is near its expiry.
type Source struct {
	CLIPath     string // default "authproxy", looked up on PATH
	Environment string // "prod" or "staging"
	Profile     string // "default" unless named
	Run         Runner
	Now         func() time.Time

	mu     sync.Mutex
	cached *Token
}

// Error is a sign-in problem the user fixes outside Terraform; Summary and Detail become the diagnostic.
type Error struct {
	Summary string
	Detail  string
}

func (e *Error) Error() string { return e.Summary + ": " + e.Detail }

func (s *Source) loginCommand() string {
	cmd := "authproxy login"
	if s.Environment == "staging" {
		cmd += " --staging"
	}
	if s.Profile != "" && s.Profile != "default" {
		cmd += " --profile " + s.Profile
	}
	return cmd
}

func (s *Source) args() []string {
	a := []string{"auth", "print-access-token", "--format", "json", "--no-input"}
	if s.Environment == "staging" {
		a = append(a, "--staging")
	}
	if s.Profile != "" && s.Profile != "default" {
		a = append(a, "--profile", s.Profile)
	}
	return a
}

// Token returns a valid access token, asking the CLI when there is none or it is near its expiry.
func (s *Source) Token(ctx context.Context) (*Token, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if s.cached != nil && now.Add(refreshSkew).Before(time.UnixMilli(s.cached.ExpiresAt)) {
		return s.cached, nil
	}
	t, err := s.fetch(ctx)
	if err != nil {
		return nil, err
	}
	s.cached = t
	return t, nil
}

// Invalidate drops the cached token (after a 401), so the next Token asks the CLI again.
func (s *Source) Invalidate() {
	s.mu.Lock()
	s.cached = nil
	s.mu.Unlock()
}

func (s *Source) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Source) fetch(ctx context.Context) (*Token, error) {
	path := s.CLIPath
	if path == "" {
		path = "authproxy"
	}
	run := s.Run
	if run == nil {
		run = ExecRunner
	}
	res, err := run(ctx, path, s.args())
	if err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return nil, &Error{
				Summary: "The AuthProxy CLI is needed to sign in",
				Detail: fmt.Sprintf("The provider gets its access token from the AuthProxy CLI, which isn't on your PATH (%q). "+
					"Install it (`brew install getauthproxy/tap/authproxy`, or see https://github.com/getauthproxy/cli), "+
					"then run `%s`.", path, s.loginCommand()),
			}
		}
		return nil, &Error{Summary: "Could not run the AuthProxy CLI", Detail: err.Error()}
	}
	stderr := sanitize(string(res.Stderr))
	switch res.ExitCode {
	case 0:
	case 4:
		return nil, &Error{
			Summary: "Not signed in to AuthProxy",
			Detail: fmt.Sprintf("No usable sign-in for environment %s (profile %s): you haven't signed in, or the sign-in "+
				"expired or was revoked. Run `%s`, then run Terraform again.", s.envName(), s.profileName(), s.loginCommand()),
		}
	case 2:
		return nil, &Error{
			Summary: "Upgrade the AuthProxy CLI",
			Detail: fmt.Sprintf("This provider needs `authproxy auth print-access-token`, in the AuthProxy CLI %s or later. "+
				"The CLI said: %s", MinCLIVersion, stderr),
		}
	default:
		if strings.Contains(stderr, "credentials.lock") {
			return nil, &Error{
				Summary: "The AuthProxy sign-in is busy",
				Detail:  "Another AuthProxy CLI process holds the sign-in lock (credentials.lock). Retry in a moment.",
			}
		}
		return nil, &Error{
			Summary: "The AuthProxy CLI could not give a token",
			Detail:  fmt.Sprintf("`authproxy auth print-access-token` exited %d: %s", res.ExitCode, stderr),
		}
	}
	var t Token
	if err := json.Unmarshal(bytes.TrimSpace(res.Stdout), &t); err != nil || t.AccessToken == "" || t.ExpiresAt == 0 {
		return nil, &Error{
			Summary: "Unexpected answer from the AuthProxy CLI",
			Detail:  fmt.Sprintf("`authproxy auth print-access-token --format json` did not print a token. Upgrade the CLI to %s or later.", MinCLIVersion),
		}
	}
	if err := checkAPIBase(t.APIBase); err != nil {
		return nil, &Error{Summary: "Unexpected answer from the AuthProxy CLI", Detail: err.Error()}
	}
	return &t, nil
}

func (s *Source) envName() string {
	if s.Environment == "" {
		return "prod"
	}
	return s.Environment
}

func (s *Source) profileName() string {
	if s.Profile == "" {
		return "default"
	}
	return s.Profile
}

// checkAPIBase accepts an https origin, or http on loopback (the CLI's own rule for its test overrides).
func checkAPIBase(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.User != nil {
		return fmt.Errorf("the sign-in's API origin %q is not an origin", raw)
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		h := u.Hostname()
		if h == "localhost" || h == "127.0.0.1" || h == "::1" {
			return nil
		}
	}
	return fmt.Errorf("the sign-in's API origin %q must use https", raw)
}

// sanitize keeps one line of printable text from the CLI's stderr (it may quote server text).
func sanitize(s string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(s) {
		switch {
		case r == '\n' || r == '\t':
			b.WriteRune(' ')
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069):
		default:
			b.WriteRune(r)
		}
	}
	out := b.String()
	if len(out) > 500 {
		out = out[:500] + "…"
	}
	return out
}
