package provider

// The end-to-end harness: the real `terraform` binary drives this provider (built from source, installed with
// dev_overrides) through a fake AuthProxy CLI, against either
//   - the in-process fake API (fake_api_test.go), by default, or
//   - a REAL dashboard (`AUTHPROXY_CONTRACT_URL`, its org `AUTHPROXY_CONTRACT_ORG`, default `e2e`): the contract test,
//     `make test-terraform-provider` in the monorepo, against `wrangler dev` with the e2e D1 and LOCAL_DEV.
// Between the provider and either API sits the edge shim (`recorder`), which plays the AuthProxy proxy's bearer path:
// it checks the bearer, strips it and sets X-Auth-Scope from the sign-in's scope (LOCAL_DEV reads it as the proxy would
// send it). It also records every request for the assertions, and can make the organization invisible (the 404 the
// membership check answers for another environment, profile or a removed membership).
// Skipped when terraform isn't on PATH or with -short.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

const e2eToken = "ap_at_e2e"

type recorder struct {
	mu       sync.Mutex
	inner    http.Handler
	org      string
	scope    string
	hidden   bool
	requests []string // "METHOD path?query body"
	bodies   []map[string]any
}

func (rc *recorder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	r.Body = io.NopCloser(bytes.NewReader(raw))
	var body map[string]any
	_ = json.Unmarshal(raw, &body)
	rc.mu.Lock()
	rc.requests = append(rc.requests, fmt.Sprintf("%s %s?%s %s", r.Method, r.URL.Path, r.URL.RawQuery, strings.TrimSpace(string(raw))))
	rc.bodies = append(rc.bodies, body)
	hidden, scope := rc.hidden, rc.scope
	rc.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer "+e2eToken {
		w.WriteHeader(401)
		_, _ = io.WriteString(w, `{"message":"Sign in again","code":"unauthorized"}`)
		return
	}
	if hidden && strings.HasPrefix(r.URL.Path, "/api/"+rc.org+"/") {
		w.WriteHeader(404)
		_, _ = io.WriteString(w, `{"message":"Organization not found","code":"not_found"}`)
		return
	}
	r.Header.Del("Authorization")
	r.Header.Set("X-Auth-Scope", scope)
	rc.inner.ServeHTTP(w, r)
}

type harness struct {
	t        *testing.T
	org      string
	contract bool
	api      *fakeAPI // nil in contract mode
	rec      *recorder
	srv      *httptest.Server
	bin      string // dev_overrides dir
	cliDir   string
	env      []string
	applied  map[string]bool // dirs to destroy at the end (contract mode: the D1 is shared by every test)
	site     string          // contract mode: a site to attach entities to ("in use")
	after    []func()        // contract mode: prerequisite deletes, run after the destroys
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	if testing.Short() {
		t.Skip("end to end: -short")
	}
	if runtime.GOOS == "windows" {
		t.Skip("end to end: the fake CLI is a shell script")
	}
	tf, err := exec.LookPath("terraform")
	if err != nil {
		t.Skip("end to end: terraform is not on PATH")
	}
	h := &harness{t: t, org: "acme", applied: map[string]bool{}}
	var inner http.Handler
	if base := os.Getenv("AUTHPROXY_CONTRACT_URL"); base != "" {
		u, err := url.Parse(base)
		if err != nil {
			t.Fatalf("AUTHPROXY_CONTRACT_URL: %v", err)
		}
		h.contract = true
		h.org = os.Getenv("AUTHPROXY_CONTRACT_ORG")
		if h.org == "" {
			h.org = "e2e"
		}
		proxy := httputil.NewSingleHostReverseProxy(u)
		director := proxy.Director
		proxy.Director = func(r *http.Request) { director(r); r.Host = u.Host }
		inner = proxy
	} else {
		h.api = newFakeAPI(h.org)
		inner = h.api
	}
	h.rec = &recorder{inner: inner, org: h.org}
	h.srv = httptest.NewServer(h.rec)
	t.Cleanup(h.srv.Close)

	h.bin = t.TempDir()
	build := exec.Command("go", "build", "-o", filepath.Join(h.bin, "terraform-provider-authproxy"), ".")
	build.Dir = filepath.Join("..", "..")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	rc := filepath.Join(t.TempDir(), "terraformrc")
	must(t, os.WriteFile(rc, []byte(fmt.Sprintf(`provider_installation {
  dev_overrides {
    "registry.terraform.io/getauthproxy/authproxy" = %q
  }
  direct {}
}
`, h.bin)), 0o600))

	// The fake CLI prints $DIR/stdout and $DIR/stderr and exits with $DIR/exit, and logs its arguments.
	h.cliDir = t.TempDir()
	cli := filepath.Join(h.cliDir, "authproxy")
	must(t, os.WriteFile(cli, []byte(`#!/bin/sh
d="$(dirname "$0")"
echo "$@" >> "$d/args"
echo "env=${AUTHPROXY_ENV-unset} profile=${AUTHPROXY_PROFILE-unset}" >> "$d/envs"
[ -f "$d/stderr" ] && cat "$d/stderr" >&2
[ -f "$d/stdout" ] && cat "$d/stdout"
exit "$(cat "$d/exit" 2>/dev/null || echo 0)"
`), 0o700))
	h.signIn("dashboard:read dashboard:write offline_access")
	h.env = append(os.Environ(),
		"TF_CLI_CONFIG_FILE="+rc,
		"TF_IN_AUTOMATION=1",
		"CHECKPOINT_DISABLE=1",
		"AUTHPROXY_CLI="+cli,
		"AUTHPROXY_ORGANIZATION="+h.org,
		"PATH="+filepath.Dir(tf)+string(os.PathListSeparator)+os.Getenv("PATH"),
	)
	if h.contract {
		// Nothing a test made outlives it: the dashboard's D1 is shared by every test of the run.
		t.Cleanup(func() {
			// Undo what the test changed in the sign-in, so the destroys can run.
			h.hideOrg(false)
			h.signIn("dashboard:read dashboard:write offline_access")
			for dir := range h.applied {
				if code, out := h.tf(dir, "destroy", "-auto-approve", "-input=false"); code != 0 {
					t.Logf("cleanup: destroy in %s failed (%d), deleting through the API:\n%s", dir, code, out)
				}
			}
			// A destroy can fail on purpose (a state this provider refuses to read): delete whatever the provider
			// created and is still there. A 404 is the destroy having done it.
			for _, c := range h.createdByProvider() {
				if code, out := h.call(http.MethodDelete, h.path(c+"?confirm="+c[strings.LastIndex(c, "/")+1:]), nil); code != 200 && code != 404 {
					t.Logf("cleanup: delete %s: %d %v", c, code, out)
				}
			}
			// Prerequisites last: what Terraform made may still use them until it is destroyed.
			for i := len(h.after) - 1; i >= 0; i-- {
				h.after[i]()
			}
		})
	}
	return h
}

// createdByProvider: "collection/slug" of every create the provider sent (newest first).
func (h *harness) createdByProvider() []string {
	h.rec.mu.Lock()
	defer h.rec.mu.Unlock()
	prefix := "POST /api/" + h.org + "/"
	var out []string
	for i := len(h.rec.requests) - 1; i >= 0; i-- {
		req := h.rec.requests[i]
		slug, _ := h.rec.bodies[i]["slug"].(string)
		if !strings.HasPrefix(req, prefix) || slug == "" {
			continue
		}
		collection := strings.SplitN(strings.TrimPrefix(req, prefix), "?", 2)[0]
		if !strings.Contains(collection, "/") { // a top-level create, not an action such as sites/x/…/attach
			out = append(out, collection+"/"+slug)
		}
	}
	return out
}

// skipInContract: this test needs a server state the API can't produce.
func (h *harness) skipInContract(why string) {
	if h.contract {
		h.t.Skip("fake API only: " + why)
	}
}

func (h *harness) signIn(scope string) {
	tok := map[string]any{"accessToken": e2eToken, "expiresAt": time.Now().Add(time.Hour).UnixMilli(), "scope": scope,
		"apiBase": h.srv.URL, "environment": "prod", "profile": "ci"}
	raw, _ := json.Marshal(tok)
	must(h.t, os.WriteFile(filepath.Join(h.cliDir, "stdout"), raw, 0o600))
	_ = os.Remove(filepath.Join(h.cliDir, "stderr"))
	must(h.t, os.WriteFile(filepath.Join(h.cliDir, "exit"), []byte("0"), 0o600))
	if h.rec != nil {
		h.rec.mu.Lock()
		h.rec.scope = scope
		h.rec.mu.Unlock()
	}
}

func (h *harness) signOut() {
	_ = os.Remove(filepath.Join(h.cliDir, "stdout"))
	must(h.t, os.WriteFile(filepath.Join(h.cliDir, "stderr"), []byte("Not signed in. Run `authproxy login`."), 0o600))
	must(h.t, os.WriteFile(filepath.Join(h.cliDir, "exit"), []byte("4"), 0o600))
}

// tf runs terraform in dir and returns its exit code and output.
func (h *harness) tf(dir string, args ...string) (int, string) {
	h.t.Helper()
	if len(args) > 0 && (args[0] == "apply" || args[0] == "import") {
		h.applied[dir] = true
	}
	cmd := exec.Command("terraform", append(args, "-no-color")...)
	cmd.Dir = dir
	cmd.Env = h.env
	out, err := cmd.CombinedOutput()
	if ee, ok := err.(*exec.ExitError); ok {
		return ee.ExitCode(), string(out)
	}
	if err != nil {
		h.t.Fatalf("terraform %v: %v", args, err)
	}
	return 0, string(out)
}

func (h *harness) apply(dir, config string) string {
	h.t.Helper()
	writeConfig(h.t, dir, config)
	code, out := h.tf(dir, "apply", "-auto-approve", "-input=false")
	if code != 0 {
		h.t.Fatalf("apply failed (%d):\n%s", code, out)
	}
	return out
}

func writeConfig(t *testing.T, dir, resources string) {
	t.Helper()
	must(t, os.WriteFile(filepath.Join(dir, "main.tf"), []byte(`terraform {
  required_providers {
    authproxy = { source = "getauthproxy/authproxy" }
  }
}

provider "authproxy" {
  profile = "ci"
}
`+resources), 0o600))
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// --- what the provider sent (through the shim, in both modes) ---

func (h *harness) lastRequest(method string) (string, map[string]any) {
	h.rec.mu.Lock()
	defer h.rec.mu.Unlock()
	for i := len(h.rec.requests) - 1; i >= 0; i-- {
		if strings.HasPrefix(h.rec.requests[i], method+" ") {
			return h.rec.requests[i], h.rec.bodies[i]
		}
	}
	return "", nil
}

func (h *harness) count(method string) int {
	h.rec.mu.Lock()
	defer h.rec.mu.Unlock()
	n := 0
	for _, r := range h.rec.requests {
		if strings.HasPrefix(r, method+" ") {
			n++
		}
	}
	return n
}

// secretsSent: every clientSecret the provider sent, in order.
func (h *harness) secretsSent() []string {
	h.rec.mu.Lock()
	defer h.rec.mu.Unlock()
	var out []string
	for _, b := range h.rec.bodies {
		if s, ok := b["clientSecret"].(string); ok && s != "" {
			out = append(out, s)
		}
	}
	return out
}

// path: "/api/<org>/<rest>".
func (h *harness) path(rest string) string { return "/api/" + h.org + "/" + rest }

// --- changes made outside Terraform (the dashboard's API, in both modes; not recorded) ---

// call sends a request as an owner would from outside Terraform, straight to the API behind the shim.
func (h *harness) call(method, path string, body any) (int, map[string]any) {
	h.t.Helper()
	var reader io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		reader = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(method, path, reader)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Auth-Scope", "dashboard:read dashboard:write")
	w := httptest.NewRecorder()
	h.rec.inner.ServeHTTP(w, req)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func (h *harness) mustCall(method, path string, body any) map[string]any {
	h.t.Helper()
	code, out := h.call(method, path, body)
	if code < 200 || code > 299 {
		h.t.Fatalf("%s %s: %d %v", method, path, code, out)
	}
	return out
}

// deleteOutside deletes an entity the way the dashboard would (confirm = its slug).
func (h *harness) deleteOutside(collection, slug string) {
	h.mustCall(http.MethodDelete, h.path(collection+"/"+slug+"?confirm="+slug), nil)
}

// hideOrg makes the organization invisible to the provider's sign-in (or visible again).
func (h *harness) hideOrg(hidden bool) {
	h.rec.mu.Lock()
	h.rec.hidden = hidden
	h.rec.mu.Unlock()
}

// setInUse attaches an entity to a site (so its delete answers 409 in_use), or detaches it.
// attachment: the site attach path segment and input key, e.g. ("identity-providers", "identityProvider").
func (h *harness) setInUse(collection, inputKey, slug string, inUse bool) {
	h.t.Helper()
	if !h.contract {
		h.api.mu.Lock()
		h.api.inUse[slug] = inUse
		h.api.mu.Unlock()
		return
	}
	if h.site == "" {
		h.site = "tf-contract-" + strings.ToLower(strings.ReplaceAll(h.t.Name(), "/", "-"))
		if len(h.site) > 50 {
			h.site = h.site[:50]
		}
		h.site = strings.TrimRight(h.site, "-")
		h.mustCall(http.MethodPost, h.path("sites"), map[string]any{"name": h.site, "slug": h.site, "backendUrl": "https://example.com"})
		site := h.site
		h.t.Cleanup(func() { h.call(http.MethodDelete, h.path("sites/"+site+"?confirm="+site), nil) })
	}
	action := "detach"
	if inUse {
		action = "attach"
	}
	h.mustCall(http.MethodPost, h.path("sites/"+h.site+"/"+collection+"/"+action), map[string]any{inputKey: slug})
}

// ensure creates a prerequisite entity in contract mode (the fake doesn't check references), deleted at the end.
func (h *harness) ensure(collection, slug string, body map[string]any) {
	h.t.Helper()
	if !h.contract {
		return
	}
	body["slug"] = slug
	h.mustCall(http.MethodPost, h.path(collection), body)
	h.after = append(h.after, func() {
		if code, out := h.call(http.MethodDelete, h.path(collection+"/"+slug+"?confirm="+slug), nil); code != 200 && code != 204 && code != 404 {
			h.t.Logf("cleanup: delete %s/%s: %d %v", collection, slug, code, out)
		}
	})
}
