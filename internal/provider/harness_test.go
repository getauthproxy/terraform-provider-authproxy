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
	"regexp"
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
	contract bool     // hidden: ask the real server for an organization that doesn't exist, instead of answering here
	requests []string // "METHOD path?query body"
	bodies   []map[string]any
	statuses []int // the answer's status, per request (0 until answered)
}

// statusWriter keeps the status the inner handler answered.
type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

func (rc *recorder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	r.Body = io.NopCloser(bytes.NewReader(raw))
	var body map[string]any
	_ = json.Unmarshal(raw, &body)
	rc.mu.Lock()
	rc.requests = append(rc.requests, fmt.Sprintf("%s %s?%s %s", r.Method, r.URL.Path, r.URL.RawQuery, strings.TrimSpace(string(raw))))
	rc.bodies = append(rc.bodies, body)
	rc.statuses = append(rc.statuses, 0)
	i := len(rc.statuses) - 1
	hidden, scope := rc.hidden, rc.scope
	rc.mu.Unlock()
	sw := &statusWriter{ResponseWriter: w}
	defer func() {
		rc.mu.Lock()
		rc.statuses[i] = sw.status
		rc.mu.Unlock()
	}()
	if ua := r.Header.Get("User-Agent"); !providerUA.MatchString(ua) {
		// Every call the provider makes names it, with Terraform's version and the comment (README, "What the
		// provider sends"); the tests run terraform with TF_IN_AUTOMATION and without DO_NOT_TRACK.
		sw.WriteHeader(400)
		_, _ = io.WriteString(sw, `{"message":"unexpected User-Agent `+strings.ReplaceAll(ua, `"`, "'")+`","code":"bad_request"}`)
		return
	}
	if r.Header.Get("Authorization") != "Bearer "+e2eToken {
		sw.WriteHeader(401)
		_, _ = io.WriteString(sw, `{"message":"Sign in again","code":"unauthorized"}`)
		return
	}
	if hidden && strings.HasPrefix(r.URL.Path, "/api/"+rc.org+"/") {
		// The real server's answer for an organization this sign-in can't see: one that doesn't exist (the fake
		// answers for an unknown organization as the dashboard does).
		r.URL.Path = "/api/" + hiddenOrgSlug + "/" + strings.TrimPrefix(r.URL.Path, "/api/"+rc.org+"/")
	}
	r.Header.Del("Authorization")
	r.Header.Set("X-Auth-Scope", scope)
	if !rc.contract {
		r.Header.Set(fromProviderHeader, "1") // the fake checks the provider's calls against required-operations.json
	}
	rc.inner.ServeHTTP(sw, r)
}

// providerUA: the User-Agent the harness expects from the provider (useragent.go).
var providerUA = regexp.MustCompile(`^terraform-provider-authproxy/\S+ terraform/\S+ \([a-z0-9]+-[a-z0-9]+; ci(; agent)?\)`)

// fromProviderHeader marks, for the fake, a request the provider sent (not the harness's own setup calls).
const fromProviderHeader = "X-Fake-From-Provider"

// hiddenOrgSlug: an organization slug no dashboard has (hideOrg in contract mode).
const hiddenOrgSlug = "tf-contract-no-such-org"

// managedCollections: the collections this provider has resources for. Contract mode refuses to start on an
// organization that already holds any of their entities (built-ins aside): its cleanup deletes what the provider
// created, so it must never share an organization with real data.
var managedCollections = []string{"service-accounts", "identity-providers", "access-policies", "rate-limit-policies", "mcp-servers", "registered-clients",
	"export-destinations", "connection-providers"}

// contractURL checks AUTHPROXY_CONTRACT_URL: a loopback http(s) URL only (the harness acts as an owner there).
func contractURL(base string) (*url.URL, error) {
	u, err := url.Parse(base)
	if err != nil {
		return nil, err
	}
	host := u.Hostname()
	if (u.Scheme != "http" && u.Scheme != "https") || (host != "localhost" && host != "127.0.0.1" && host != "::1") {
		return nil, fmt.Errorf("must be a local dashboard (http://localhost:<port> or 127.0.0.1), got %q", base)
	}
	return u, nil
}

// leftovers: the entities the organization already holds in the managed collections ("collection/slug").
func (h *harness) leftovers() []string {
	var out []string
	for _, c := range managedCollections {
		code, body := h.call(http.MethodGet, h.path(c), nil)
		if code != 200 {
			out = append(out, fmt.Sprintf("%s: GET answered %d", c, code))
			continue
		}
		for _, list := range body {
			items, _ := list.([]any)
			for _, it := range items {
				m, _ := it.(map[string]any)
				if m == nil || m["builtIn"] == true {
					continue
				}
				slug, _ := m["slug"].(string)
				out = append(out, c+"/"+slug)
			}
		}
	}
	return out
}

type harness struct {
	t        *testing.T
	org      string
	contract bool
	tfPath   string   // the terraform or tofu binary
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
	// AUTHPROXY_TF_BINARY: another Terraform, or an OpenTofu, by path.
	name := os.Getenv("AUTHPROXY_TF_BINARY")
	if name == "" {
		name = "terraform"
	}
	tf, err := exec.LookPath(name)
	if err != nil {
		if name != "terraform" {
			t.Fatalf("AUTHPROXY_TF_BINARY: %v", err)
		}
		t.Skip("end to end: terraform is not on PATH")
	}
	h := &harness{t: t, tfPath: tf, org: "acme", applied: map[string]bool{}}
	var inner http.Handler
	if base := os.Getenv("AUTHPROXY_CONTRACT_URL"); base != "" {
		u, err := contractURL(base)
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
	h.rec = &recorder{inner: inner, org: h.org, contract: h.contract}
	if h.contract {
		if left := h.leftovers(); len(left) > 0 {
			t.Fatalf("contract mode: organization %q already holds %v. The cleanup deletes what the provider creates, so "+
				"it runs only on an organization with none of these (a fresh D1, as `make test-terraform-provider` makes)", h.org, left)
		}
	}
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
    "registry.opentofu.org/getauthproxy/authproxy" = %q
  }
  direct {}
}
`, h.bin, h.bin)), 0o600))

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
		"DO_NOT_TRACK=", // the User-Agent check below expects the comment (os/exec keeps the last value)
		"CHECKPOINT_DISABLE=1",
		"AUTHPROXY_CLI="+cli,
		"AUTHPROXY_ORGANIZATION="+h.org,
		"PATH="+filepath.Dir(tf)+string(os.PathListSeparator)+os.Getenv("PATH"),
	)
	env := h.env
	if h.contract {
		// Nothing a test made outlives it: the dashboard's D1 is shared by every test of the run.
		t.Cleanup(func() {
			// Undo what the test changed in the sign-in and the environment, so the destroys can run.
			h.hideOrg(false)
			h.env = env
			h.signIn("dashboard:read dashboard:write offline_access")
			for dir := range h.applied {
				if code, out := h.tf(dir, "destroy", "-auto-approve", "-input=false"); code != 0 {
					t.Logf("cleanup: destroy in %s failed (%d), deleting through the API:\n%s", dir, code, out)
				}
			}
			// A destroy can fail on purpose (a state this provider refuses to read): delete whatever the provider
			// created and is still there. A 404 is the destroy having done it.
			for _, c := range h.createdByProvider() {
				h.deleteCreated(c)
			}
			// Prerequisites last: what Terraform made may still use them until it is destroyed.
			for i := len(h.after) - 1; i >= 0; i-- {
				h.after[i]()
			}
		})
	}
	return h
}

// deleteCreated deletes "collection/slug" (a 404 is fine). A site is confirmed with its name, and takes its own
// "<slug>-access" policy with it (AuthProxy leaves that policy behind).
func (h *harness) deleteCreated(c string) {
	slug := c[strings.LastIndex(c, "/")+1:]
	confirm := slug
	if strings.HasPrefix(c, "sites/") {
		if code, body := h.call(http.MethodGet, h.path(c), nil); code == 200 {
			if site, _ := body["site"].(map[string]any); site != nil {
				confirm, _ = site["name"].(string)
			}
		}
	}
	if code, out := h.call(http.MethodDelete, h.path(c+"?confirm="+url.QueryEscape(confirm)), nil); code != 200 && code != 404 {
		h.t.Logf("cleanup: delete %s: %d %v", c, code, out)
	}
	if strings.HasPrefix(c, "sites/") {
		h.deleteCreated("access-policies/" + slug + "-access")
	}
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
		// Only a create the server accepted: a refused one (slug taken, 401, 404) made nothing to delete, and its
		// slug may name an entity that isn't the test's.
		if !strings.HasPrefix(req, prefix) || slug == "" || h.rec.statuses[i] < 200 || h.rec.statuses[i] > 299 {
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
	cmd := exec.Command(h.tfPath, append(args, "-no-color")...)
	cmd.Dir = dir
	cmd.Env = h.env
	out, err := cmd.CombinedOutput()
	h.indentState(dir)
	if ee, ok := err.(*exec.ExitError); ok {
		return ee.ExitCode(), string(out)
	}
	if err != nil {
		h.t.Fatalf("terraform %v: %v", args, err)
	}
	return 0, string(out)
}

// indentState: OpenTofu writes the state on one line, Terraform indented, as the tests read it.
func (h *harness) indentState(dir string) {
	file := filepath.Join(dir, "terraform.tfstate")
	raw, err := os.ReadFile(file)
	if err != nil || bytes.Contains(raw, []byte("\n  ")) {
		return
	}
	var out bytes.Buffer
	if json.Indent(&out, raw, "", "  ") == nil && out.Len() > 0 {
		must(h.t, os.WriteFile(file, out.Bytes(), 0o600))
	}
}

// importsByIdentity: whether an import block takes an identity here (Terraform 1.12 and OpenTofu 1.12 on).
func (h *harness) importsByIdentity() bool {
	h.t.Helper()
	out, err := exec.Command(h.tfPath, "version", "-json").Output()
	must(h.t, err)
	var v struct {
		Version string `json:"terraform_version"`
	}
	must(h.t, json.Unmarshal(out, &v))
	return !strings.HasPrefix(v.Version, "1.11.")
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

// exchangeSecretsSent: every tokenExchange.exchangeClientSecret the provider sent, in order.
func (h *harness) exchangeSecretsSent() []string {
	h.rec.mu.Lock()
	defer h.rec.mu.Unlock()
	var out []string
	for _, b := range h.rec.bodies {
		if te, ok := b["tokenExchange"].(map[string]any); ok {
			if s, ok := te["exchangeClientSecret"].(string); ok && s != "" {
				out = append(out, s)
			}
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
		h.site = siteSlug(h.t.Name())
		body := map[string]any{"name": h.site, "slug": h.site, "backendUrl": "https://example.com"}
		if collection == "mcp-servers" || collection == "registered-clients" {
			// MCP servers and registered clients attach to federated (mcp) sites (422 wrong_site_type otherwise)
			body["siteType"] = "mcp"
		}
		h.mustCall(http.MethodPost, h.path("sites"), body)
		site := h.site
		h.t.Cleanup(func() {
			h.call(http.MethodDelete, h.path("sites/"+site+"?confirm="+site), nil)
			// A new site gets its own access policy ("<site> access", ADR-021), which outlives it.
			policy := site + "-access"
			if code, out := h.call(http.MethodDelete, h.path("access-policies/"+policy+"?confirm="+policy), nil); code != 200 && code != 404 {
				h.t.Logf("cleanup: delete access-policies/%s: %d %v", policy, code, out)
			}
		})
	}
	action := "detach"
	if inUse {
		action = "attach"
	}
	h.mustCall(http.MethodPost, h.path("sites/"+h.site+"/"+collection+"/"+action), map[string]any{inputKey: slug})
}

// setExchangeUser makes something exchange the users' tokens of identity provider idp (so turning retainUserTokens off
// answers 409 in_use), or stops it. In contract mode: an MCP server entity with idp_token token exchange, deleted at
// the latest before the destroys.
func (h *harness) setExchangeUser(idp string, on bool) {
	h.t.Helper()
	if !h.contract {
		h.api.mu.Lock()
		h.api.exchangeUsers[idp] = on
		h.api.mu.Unlock()
		return
	}
	slug := "tf-xu-" + idp
	if !on {
		h.mustCall(http.MethodDelete, h.path("mcp-servers/"+slug+"?confirm="+slug), nil)
		return
	}
	h.mustCall(http.MethodPost, h.path("mcp-servers"), map[string]any{"name": "Exchange user", "slug": slug,
		"url": "https://mcp.example.com/mcp", "authType": "token_exchange",
		"tokenExchange": map[string]any{"identityProvider": idp, "subject": "idp_token", "profile": "rfc8693", "audience": "api://wiki"}})
	// Runs before the destroys (t.Cleanup is LIFO, the harness's cleanup was registered first): a test that fails while
	// it is on must not leave a dependent that refuses the identity provider's destroy.
	h.t.Cleanup(func() {
		if code, out := h.call(http.MethodDelete, h.path("mcp-servers/"+slug+"?confirm="+slug), nil); code != 200 && code != 404 {
			h.t.Logf("cleanup: delete mcp-servers/%s: %d %v", slug, code, out)
		}
	})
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

// siteSlug: a valid site slug made from a test name (lowercase letters, digits and single hyphens, 50 at most).
func siteSlug(testName string) string {
	var b strings.Builder
	b.WriteString("tf-contract-")
	for _, r := range strings.ToLower(testName) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else if !strings.HasSuffix(b.String(), "-") {
			b.WriteByte('-')
		}
	}
	slug := b.String()
	if len(slug) > 50 {
		slug = slug[:50]
	}
	return strings.TrimRight(slug, "-")
}
