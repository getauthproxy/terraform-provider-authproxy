package auth

import (
	"context"
	"errors"
	"os/exec"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

const goodJSON = `{"accessToken":"ap_at_1","expiresAt":%d,"scope":"dashboard:read dashboard:write offline_access","apiBase":"https://dash.authproxy.app","asBase":"https://authproxy.app","resource":"https://dash.authproxy.app","environment":"prod","profile":"default"}`

var now = time.UnixMilli(1_900_000_000_000)

type fakeCLI struct {
	calls [][]string
	envs  [][]string
	res   []RunResult
	err   error
}

func (f *fakeCLI) run(_ context.Context, _ string, args, env []string) (RunResult, error) {
	f.calls = append(f.calls, args)
	f.envs = append(f.envs, env)
	if f.err != nil {
		return RunResult{}, f.err
	}
	r := f.res[0]
	if len(f.res) > 1 {
		f.res = f.res[1:]
	}
	return r, nil
}

func ok(expiresAt int64) RunResult { return okFor(expiresAt, "prod", "default") }

func okFor(expiresAt int64, env, profile string) RunResult {
	j := strings.Replace(goodJSON, "%d", itoa(expiresAt), 1)
	j = strings.Replace(j, `"environment":"prod","profile":"default"`, `"environment":"`+env+`","profile":"`+profile+`"`, 1)
	return RunResult{Stdout: []byte(j)}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

func src(f *fakeCLI) *Source {
	return &Source{Environment: "prod", Profile: "default", Run: f.run, Now: func() time.Time { return now }}
}

func TestTokenParsesTheCLIsJSONAndCachesIt(t *testing.T) {
	f := &fakeCLI{res: []RunResult{ok(now.Add(time.Hour).UnixMilli())}}
	s := src(f)
	tok, err := s.Token(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if tok.AccessToken != "ap_at_1" || tok.APIBase != "https://dash.authproxy.app" || !tok.CanWrite() {
		t.Fatalf("got %+v", tok)
	}
	if _, err := s.Token(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(f.calls) != 1 {
		t.Fatalf("a cached token must not run the CLI again: %d runs", len(f.calls))
	}
}

func TestTokenAsksAgainNearExpiryAndAfterInvalidate(t *testing.T) {
	f := &fakeCLI{res: []RunResult{ok(now.Add(30 * time.Second).UnixMilli())}}
	s := src(f)
	_, _ = s.Token(context.Background())
	_, _ = s.Token(context.Background())
	if len(f.calls) != 2 {
		t.Fatalf("a token within 60 s of expiry is asked for again: %d runs", len(f.calls))
	}
	f.res = []RunResult{ok(now.Add(time.Hour).UnixMilli())}
	_, _ = s.Token(context.Background())
	_, _ = s.Token(context.Background())
	if len(f.calls) != 3 {
		t.Fatalf("want 3 runs, got %d", len(f.calls))
	}
	s.Invalidate()
	_, _ = s.Token(context.Background())
	if len(f.calls) != 4 {
		t.Fatalf("Invalidate must force a new run: %d runs", len(f.calls))
	}
}

func TestArgsNameTheEnvironmentAndProfile(t *testing.T) {
	cases := []struct {
		env, profile string
		want         []string
	}{
		{"prod", "default", []string{"auth", "print-access-token", "--format", "json", "--no-input", "--profile", "default"}},
		{"staging", "default", []string{"auth", "print-access-token", "--format", "json", "--no-input", "--staging", "--profile", "default"}},
		{"prod", "work", []string{"auth", "print-access-token", "--format", "json", "--no-input", "--profile", "work"}},
	}
	for _, c := range cases {
		f := &fakeCLI{res: []RunResult{okFor(now.Add(time.Hour).UnixMilli(), c.env, c.profile)}}
		s := src(f)
		s.Environment, s.Profile = c.env, c.profile
		if _, err := s.Token(context.Background()); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(f.calls[0], c.want) {
			t.Errorf("%s/%s: got %v", c.env, c.profile, f.calls[0])
		}
	}
}

func authErr(t *testing.T, err error) *Error {
	t.Helper()
	var e *Error
	if !errors.As(err, &e) {
		t.Fatalf("want *auth.Error, got %v", err)
	}
	return e
}

func TestErrorsSayWhatToDo(t *testing.T) {
	cases := []struct {
		name        string
		f           *fakeCLI
		env, prof   string
		summary     string
		detailParts []string
	}{
		{"not installed", &fakeCLI{err: &exec.Error{Name: "authproxy", Err: exec.ErrNotFound}}, "prod", "default",
			"The AuthProxy CLI is needed to sign in", []string{"brew install getauthproxy/tap/authproxy", "authproxy login"}},
		{"not signed in", &fakeCLI{res: []RunResult{{ExitCode: 4, Stderr: []byte("Not signed in.")}}}, "staging", "work",
			"Not signed in to AuthProxy", []string{"`authproxy login --staging --profile work`", "environment staging (profile work)"}},
		{"too old", &fakeCLI{res: []RunResult{{ExitCode: 2, Stderr: []byte("error: unknown command `auth`")}}}, "prod", "default",
			"Upgrade the AuthProxy CLI", []string{MinCLIVersion, "unknown command"}},
		{"lock busy", &fakeCLI{res: []RunResult{{ExitCode: 1, Stderr: []byte("error: Another authproxy process holds the sign-in lock (credentials.lock). Retry in a moment.")}}}, "prod", "default",
			"The AuthProxy sign-in is busy", []string{"credentials.lock"}},
		{"other failure", &fakeCLI{res: []RunResult{{ExitCode: 3, Stderr: []byte("error: Token refresh failed (500)\x1b[31m")}}}, "prod", "default",
			"The AuthProxy CLI could not give a token", []string{"exited 3", "Token refresh failed (500)[31m"}},
		{"not json", &fakeCLI{res: []RunResult{{Stdout: []byte("ap_at_bare")}}}, "prod", "default",
			"Unexpected answer from the AuthProxy CLI", []string{MinCLIVersion}},
		{"http origin", &fakeCLI{res: []RunResult{{Stdout: []byte(`{"accessToken":"x","expiresAt":1,"apiBase":"http://evil.example"}`)}}}, "prod", "default",
			"Unexpected answer from the AuthProxy CLI", []string{"must use https"}},
		{"temporary", &fakeCLI{res: []RunResult{{ExitCode: 5, Stderr: []byte("error: AuthProxy couldn't refresh your sign-in right now (HTTP 503). Retry in a moment.")}}}, "prod", "default",
			"AuthProxy is temporarily unreachable", []string{"Retry", "HTTP 503"}},
		{"another environment", &fakeCLI{res: []RunResult{okFor(now.Add(time.Hour).UnixMilli(), "staging", "default")}}, "prod", "default",
			"The AuthProxy CLI answered for another sign-in", []string{"Asked for environment prod, profile default", `got environment "staging"`}},
		{"another profile", &fakeCLI{res: []RunResult{okFor(now.Add(time.Hour).UnixMilli(), "prod", "default")}}, "prod", "work",
			"The AuthProxy CLI answered for another sign-in", []string{`profile "default"`}},
		{"no environment field", &fakeCLI{res: []RunResult{{Stdout: []byte(`{"accessToken":"x","expiresAt":1,"apiBase":"https://dash.authproxy.app"}`)}}}, "prod", "default",
			"The AuthProxy CLI answered for another sign-in", []string{MinCLIVersion}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := src(c.f)
			s.Environment, s.Profile = c.env, c.prof
			_, err := s.Token(context.Background())
			e := authErr(t, err)
			if e.Summary != c.summary {
				t.Errorf("summary %q", e.Summary)
			}
			for _, p := range c.detailParts {
				if !strings.Contains(e.Detail, p) {
					t.Errorf("detail %q lacks %q", e.Detail, p)
				}
			}
			if strings.ContainsRune(e.Detail, 0x1b) {
				t.Errorf("control characters from the CLI reach the diagnostic: %q", e.Detail)
			}
		})
	}
}

func TestCheckAPIBase(t *testing.T) {
	for _, good := range []string{"https://dash.authproxy.app", "http://127.0.0.1:8080", "http://localhost:1"} {
		if err := checkAPIBase(good); err != nil {
			t.Errorf("%s: %v", good, err)
		}
	}
	for _, bad := range []string{"", "dash.authproxy.app", "http://dash.authproxy.app", "https://dash.authproxy.app/api", "https://u@dash.authproxy.app", "ftp://x", "https://dash.authproxy.app#x", "https://dash.authproxy.app#"} {
		if err := checkAPIBase(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestCanWrite(t *testing.T) {
	if (&Token{Scope: "dashboard:read offline_access"}).CanWrite() {
		t.Fatal("read-only scope can write")
	}
	if (&Token{Scope: "dashboard:writer"}).CanWrite() {
		t.Fatal("prefix match")
	}
}

func TestTheShellCannotPickAnotherEnvironmentOrProfile(t *testing.T) {
	t.Setenv("AUTHPROXY_ENV", "staging")
	t.Setenv("AUTHPROXY_PROFILE", "other")
	t.Setenv("AUTHPROXY_KEEP_ME", "1")
	f := &fakeCLI{res: []RunResult{ok(now.Add(time.Hour).UnixMilli())}}
	if _, err := src(f).Token(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, kv := range f.envs[0] {
		if strings.HasPrefix(kv, "AUTHPROXY_ENV=") || strings.HasPrefix(kv, "AUTHPROXY_PROFILE=") {
			t.Fatalf("the CLI inherited %s", kv)
		}
	}
	found := false
	for _, kv := range f.envs[0] {
		found = found || kv == "AUTHPROXY_KEEP_ME=1"
	}
	if !found {
		t.Fatal("the rest of the environment must be passed")
	}
	if got := strings.Join(f.calls[0], " "); strings.Contains(got, "--staging") || !strings.HasSuffix(got, "--profile default") {
		t.Fatalf("args %q", got)
	}
}

func TestACLIThatHangsIsStopped(t *testing.T) {
	s := &Source{Environment: "prod", Profile: "default", Timeout: 50 * time.Millisecond,
		Run: func(ctx context.Context, _ string, _, _ []string) (RunResult, error) {
			<-ctx.Done()
			return RunResult{}, ctx.Err()
		}}
	start := time.Now()
	_, err := s.Token(context.Background())
	e := authErr(t, err)
	if e.Summary != "The AuthProxy CLI didn't answer" || time.Since(start) > 5*time.Second {
		t.Fatalf("got %+v after %s", e, time.Since(start))
	}
}

func TestExecRunnerPassesExactlyTheGivenEnvironment(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	res, err := ExecRunner(context.Background(), "sh", []string{"-c", `printf "%s" "$ONLY"; [ -z "$HOME_X" ] && exit 7`}, []string{"ONLY=yes"})
	if err != nil || string(res.Stdout) != "yes" || res.ExitCode != 7 {
		t.Fatalf("res=%+v err=%v", res, err)
	}
}
