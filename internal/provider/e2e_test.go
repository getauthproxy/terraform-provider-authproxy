package provider

// End to end: the real `terraform` binary drives this provider (built from source, installed with dev_overrides)
// against a fake AuthProxy API and a fake AuthProxy CLI. Skipped when terraform isn't on PATH or with -short.

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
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

type fakeAPI struct {
	mu       sync.Mutex
	accounts map[string]map[string]any // slug → view
	requests []string                  // "METHOD path?query body"
	bodies   []map[string]any
	token    string
	// orgHidden: the sign-in can't see the organization (another environment, profile or a removed membership).
	orgHidden bool
	idps      map[string]map[string]any // slug → view
	secrets   []string                  // every clientSecret received, in order
	// inUse: deletes of these slugs answer 409 in_use (still attached to a site).
	inUse map[string]bool
}

func newFakeAPI() *fakeAPI {
	return &fakeAPI{accounts: map[string]map[string]any{}, idps: map[string]map[string]any{}, inUse: map[string]bool{}, token: "ap_at_e2e"}
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	raw, _ := io.ReadAll(r.Body)
	var body map[string]any
	_ = json.Unmarshal(raw, &body)
	f.requests = append(f.requests, fmt.Sprintf("%s %s?%s %s", r.Method, r.URL.Path, r.URL.RawQuery, strings.TrimSpace(string(raw))))
	f.bodies = append(f.bodies, body)
	if r.Header.Get("Authorization") != "Bearer "+f.token {
		w.WriteHeader(401)
		_, _ = io.WriteString(w, `{"message":"Sign in again","code":"unauthorized"}`)
		return
	}
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if !f.orgHidden && len(parts) >= 3 && parts[0] == "api" && parts[1] == "acme" && parts[2] == "identity-providers" {
		f.identityProviders(w, r, parts, body)
		return
	}
	if f.orgHidden || len(parts) < 3 || parts[0] != "api" || parts[1] != "acme" || parts[2] != "service-accounts" {
		w.WriteHeader(404)
		_, _ = io.WriteString(w, `{"message":"Organization not found","code":"not_found"}`)
		return
	}
	reply := func(status int, v any) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	switch {
	case len(parts) == 3 && r.Method == http.MethodGet:
		list := []any{}
		for _, v := range f.accounts {
			list = append(list, v)
		}
		reply(200, map[string]any{"serviceAccounts": list})
	case len(parts) == 3 && r.Method == http.MethodPost:
		slug, _ := body["slug"].(string)
		if slug == "" {
			slug = strings.ToLower(strings.ReplaceAll(body["name"].(string), " ", "-"))
		}
		view := map[string]any{"id": "sa_" + slug, "slug": slug, "name": body["name"], "description": nil,
			"scopes": body["scopes"], "rateLimitPolicy": nil, "tokens": []any{}}
		if d, ok := body["description"].(string); ok && d != "" {
			view["description"] = d
		}
		f.accounts[slug] = view
		reply(200, map[string]any{"success": true, "serviceAccount": view})
	case len(parts) == 4:
		view, ok := f.accounts[parts[3]]
		if !ok {
			reply(404, map[string]any{"message": "Service account not found", "code": "not_found"})
			return
		}
		switch r.Method {
		case http.MethodGet:
			reply(200, map[string]any{"serviceAccount": view})
		case http.MethodPatch:
			for k, v := range body {
				switch k {
				case "description":
					if v == "" {
						v = nil
					}
					view[k] = v
				case "rateLimitPolicy":
					if v == nil {
						view[k] = nil
					} else {
						view[k] = map[string]any{"slug": v, "name": v}
					}
				default:
					view[k] = v
				}
			}
			reply(200, map[string]any{"success": true, "serviceAccount": view})
		case http.MethodDelete:
			if r.URL.Query().Get("confirm") != parts[3] {
				reply(400, map[string]any{"message": "confirm doesn't name the target", "code": "confirmation_mismatch"})
				return
			}
			delete(f.accounts, parts[3])
			reply(200, map[string]any{"success": true})
		}
	}
}

func (f *fakeAPI) lastRequest(method string) (string, map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := len(f.requests) - 1; i >= 0; i-- {
		if strings.HasPrefix(f.requests[i], method+" ") {
			return f.requests[i], f.bodies[i]
		}
	}
	return "", nil
}

func (f *fakeAPI) count(method string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, r := range f.requests {
		if strings.HasPrefix(r, method+" ") {
			n++
		}
	}
	return n
}

type harness struct {
	t      *testing.T
	api    *fakeAPI
	srv    *httptest.Server
	bin    string // dev_overrides dir
	cliDir string
	env    []string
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
	h := &harness{t: t, api: newFakeAPI()}
	h.srv = httptest.NewServer(h.api)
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
		"AUTHPROXY_ORGANIZATION=acme",
		"PATH="+filepath.Dir(tf)+string(os.PathListSeparator)+os.Getenv("PATH"),
	)
	return h
}

func (h *harness) signIn(scope string) {
	tok := map[string]any{"accessToken": h.api.token, "expiresAt": time.Now().Add(time.Hour).UnixMilli(), "scope": scope,
		"apiBase": h.srv.URL, "environment": "prod", "profile": "ci"}
	raw, _ := json.Marshal(tok)
	must(h.t, os.WriteFile(filepath.Join(h.cliDir, "stdout"), raw, 0o600))
	_ = os.Remove(filepath.Join(h.cliDir, "stderr"))
	must(h.t, os.WriteFile(filepath.Join(h.cliDir, "exit"), []byte("0"), 0o600))
}

func (h *harness) signOut() {
	_ = os.Remove(filepath.Join(h.cliDir, "stdout"))
	must(h.t, os.WriteFile(filepath.Join(h.cliDir, "stderr"), []byte("Not signed in. Run `authproxy login`."), 0o600))
	must(h.t, os.WriteFile(filepath.Join(h.cliDir, "exit"), []byte("4"), 0o600))
}

// tf runs terraform in dir and returns its exit code and output.
func (h *harness) tf(dir string, args ...string) (int, string) {
	h.t.Helper()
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

const saFull = `
resource "authproxy_service_account" "ci" {
  slug              = "ci"
  name              = "CI"
  description       = "Deploys"
  scopes            = "mcp:use api:deploy"
  rate_limit_policy = "ci-limits"
}
`

const saMinimal = `
resource "authproxy_service_account" "ci" {
  slug = "ci"
  name = "CI"
}
`

func TestEndToEndServiceAccountLifecycle(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()

	// Create: one POST, then the PATCH that sets the rate-limit policy (the create takes none).
	h.apply(dir, saFull)
	post, body := h.api.lastRequest("POST")
	if !strings.HasPrefix(post, "POST /api/acme/service-accounts?") || body["slug"] != "ci" || body["scopes"] != "mcp:use api:deploy" || body["description"] != "Deploys" {
		t.Fatalf("create: %s", post)
	}
	if _, b := h.api.lastRequest("PATCH"); b["rateLimitPolicy"] != "ci-limits" {
		t.Fatalf("rate-limit policy not set: %v", b)
	}
	code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false")
	if code != 0 {
		t.Fatalf("no changes expected after create (%d):\n%s", code, out)
	}
	_, out = h.tf(dir, "state", "show", "authproxy_service_account.ci")
	for _, want := range []string{`id                 = "acme/ci"`, `organization       = "acme"`, `service_account_id = "sa_ci"`} {
		if !strings.Contains(out, want) {
			t.Fatalf("state lacks %s:\n%s", want, out)
		}
	}

	// Removing optional fields sends their defaults: the API keeps an omitted field.
	h.apply(dir, saMinimal)
	patch, b := h.api.lastRequest("PATCH")
	if b["description"] != "" || b["scopes"] != "mcp:use" || b["rateLimitPolicy"] != nil {
		t.Fatalf("update must send every managed field: %s", patch)
	}
	if _, present := b["rateLimitPolicy"]; !present {
		t.Fatalf("rateLimitPolicy must be sent as null to remove it: %s", patch)
	}
	if code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false"); code != 0 {
		t.Fatalf("no changes expected (%d):\n%s", code, out)
	}

	// Drift: a change made in the dashboard shows in the plan.
	h.api.mu.Lock()
	h.api.accounts["ci"]["name"] = "Renamed in the dashboard"
	h.api.mu.Unlock()
	code, out = h.tf(dir, "plan", "-detailed-exitcode", "-input=false")
	if code != 2 || !strings.Contains(out, `"Renamed in the dashboard" -> "CI"`) {
		t.Fatalf("drift not shown (%d):\n%s", code, out)
	}
	h.apply(dir, saMinimal)

	// Import into another root, by id: then nothing to change.
	other := t.TempDir()
	writeConfig(t, other, saMinimal)
	if code, out := h.tf(other, "import", "-input=false", "authproxy_service_account.ci", "acme/ci"); code != 0 {
		t.Fatalf("import (%d):\n%s", code, out)
	}
	if code, out := h.tf(other, "plan", "-detailed-exitcode", "-input=false"); code != 0 {
		t.Fatalf("no changes expected after import (%d):\n%s", code, out)
	}

	// Import by identity (Terraform 1.12+).
	third := t.TempDir()
	writeConfig(t, third, saMinimal+`
import {
  to       = authproxy_service_account.ci
  identity = { organization = "acme", slug = "ci" }
}
`)
	if code, out := h.tf(third, "plan", "-input=false"); code != 0 || !strings.Contains(out, "1 to import, 0 to add, 0 to change, 0 to destroy") {
		t.Fatalf("import by identity (%d):\n%s", code, out)
	}

	// Gone remotely: planned for creation again.
	h.api.mu.Lock()
	saved := h.api.accounts["ci"]
	delete(h.api.accounts, "ci")
	h.api.mu.Unlock()
	if code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false"); code != 2 || !strings.Contains(out, "will be created") {
		t.Fatalf("a deleted account must be planned for creation (%d):\n%s", code, out)
	}
	h.api.mu.Lock()
	h.api.accounts["ci"] = saved
	h.api.mu.Unlock()

	// Destroy: DELETE with confirm = the slug.
	if code, out := h.tf(dir, "destroy", "-auto-approve", "-input=false"); code != 0 {
		t.Fatalf("destroy (%d):\n%s", code, out)
	}
	del, _ := h.api.lastRequest("DELETE")
	if !strings.HasPrefix(del, "DELETE /api/acme/service-accounts/ci?confirm=ci") {
		t.Fatalf("delete: %s", del)
	}
	if len(h.api.accounts) != 0 {
		t.Fatal("not deleted")
	}

	// Every CLI run asked for the `ci` profile, and never anything but print-access-token.
	args, _ := os.ReadFile(filepath.Join(h.cliDir, "args"))
	for _, line := range strings.Split(strings.TrimSpace(string(args)), "\n") {
		if line != "auth print-access-token --format json --no-input --profile ci" {
			t.Fatalf("CLI called with %q", line)
		}
	}
}

func TestEndToEndNotSignedInFailsThePlanWithTheLoginCommand(t *testing.T) {
	h := newHarness(t)
	h.signOut()
	dir := t.TempDir()
	writeConfig(t, dir, saMinimal)
	code, out := h.tf(dir, "plan", "-input=false")
	flat := strings.Join(strings.Fields(out), " ")
	if code == 0 || !strings.Contains(flat, "Not signed in to AuthProxy") || !strings.Contains(flat, "`authproxy login --profile ci`") {
		t.Fatalf("want a sign-in error (%d):\n%s", code, out)
	}
	if n := h.api.count("GET") + h.api.count("POST"); n != 0 {
		t.Fatalf("no API request without a sign-in: %d", n)
	}
}

func TestEndToEndAReadOnlySignInPlansButDoesNotWrite(t *testing.T) {
	h := newHarness(t)
	h.signIn("dashboard:read offline_access")
	dir := t.TempDir()
	writeConfig(t, dir, saMinimal)
	if code, out := h.tf(dir, "plan", "-input=false"); code != 0 {
		t.Fatalf("a read-only sign-in plans (%d):\n%s", code, out)
	}
	code, out := h.tf(dir, "apply", "-auto-approve", "-input=false")
	if code == 0 || !strings.Contains(strings.Join(strings.Fields(out), " "), "can only read") {
		t.Fatalf("want the read-only error (%d):\n%s", code, out)
	}
	if h.api.count("POST") != 0 {
		t.Fatal("a write reached the API")
	}
}

func TestEndToEndOrganizationIsRequiredSomewhere(t *testing.T) {
	h := newHarness(t)
	h.env = append(h.env, "AUTHPROXY_ORGANIZATION=")
	dir := t.TempDir()
	writeConfig(t, dir, saMinimal)
	code, out := h.tf(dir, "plan", "-input=false")
	if code == 0 || !strings.Contains(out, "No organization") {
		t.Fatalf("want the organization error (%d):\n%s", code, out)
	}
}

func TestEndToEndTheShellCannotRedirectTheSignIn(t *testing.T) {
	h := newHarness(t)
	// The configuration says prod and profile ci; the shell says staging and profile other. The configuration wins,
	// and the CLI never sees the shell's values.
	h.env = append(h.env, "AUTHPROXY_ENV=staging", "AUTHPROXY_PROFILE=other")
	dir := t.TempDir()
	writeConfig(t, dir, saMinimal)
	cfg, _ := os.ReadFile(filepath.Join(dir, "main.tf"))
	must(t, os.WriteFile(filepath.Join(dir, "main.tf"), []byte(strings.Replace(string(cfg), `profile = "ci"`, `profile = "ci"
  environment = "prod"`, 1)), 0o600))
	if code, out := h.tf(dir, "apply", "-auto-approve", "-input=false"); code != 0 {
		t.Fatalf("apply (%d):\n%s", code, out)
	}
	envs, _ := os.ReadFile(filepath.Join(h.cliDir, "envs"))
	for _, line := range strings.Split(strings.TrimSpace(string(envs)), "\n") {
		if line != "env=unset profile=unset" {
			t.Fatalf("the CLI saw the shell's selection: %q", line)
		}
	}
	args, _ := os.ReadFile(filepath.Join(h.cliDir, "args"))
	if strings.Contains(string(args), "--staging") || strings.Contains(string(args), "other") {
		t.Fatalf("args: %s", args)
	}
}

func TestEndToEndAHiddenOrganizationIsAnErrorNotADeletion(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	h.apply(dir, saMinimal)
	h.api.mu.Lock()
	h.api.orgHidden = true
	h.api.mu.Unlock()
	code, out := h.tf(dir, "plan", "-input=false")
	flat := strings.Join(strings.Fields(out), " ")
	if code == 0 || !strings.Contains(flat, `can't find the organization "acme"`) || strings.Contains(out, "will be created") {
		t.Fatalf("want an error, not a re-create (%d):\n%s", code, out)
	}
	code, out = h.tf(dir, "destroy", "-auto-approve", "-input=false", "-refresh=false")
	if code == 0 || !strings.Contains(strings.Join(strings.Fields(out), " "), `can't find the organization "acme"`) {
		t.Fatalf("a delete that hits a hidden organization must fail (%d):\n%s", code, out)
	}
	_, out = h.tf(dir, "state", "list")
	if !strings.Contains(out, "authproxy_service_account.ci") {
		t.Fatalf("the account must stay in state:\n%s", out)
	}
}

func TestEndToEndDeletingAnAccountThatIsAlreadyGoneSucceeds(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	h.apply(dir, saMinimal)
	h.api.mu.Lock()
	delete(h.api.accounts, "ci")
	h.api.mu.Unlock()
	if code, out := h.tf(dir, "destroy", "-auto-approve", "-input=false", "-refresh=false"); code != 0 {
		t.Fatalf("destroy (%d):\n%s", code, out)
	}
	if del, _ := h.api.lastRequest("DELETE"); !strings.HasPrefix(del, "DELETE /api/acme/service-accounts/ci?confirm=ci") {
		t.Fatalf("delete: %s", del)
	}
}

func TestEndToEndValuesTheServerWouldNormaliseAreRefusedInThePlan(t *testing.T) {
	h := newHarness(t)
	for _, c := range []struct{ attr, msg string }{
		{`scopes = "mcp:use  api:deploy"`, "single spaces"},
		{`scopes = " mcp:use"`, "single spaces"},
		{`description = "trailing "`, "whitespace"},
		{`name = " CI"`, "whitespace"},
		{`rate_limit_policy = "Not A Slug"`, "lowercase"},
	} {
		dir := t.TempDir()
		cfg := strings.Replace(saMinimal, "  name = \"CI\"\n", "  name = \"CI\"\n  "+c.attr+"\n", 1)
		if strings.HasPrefix(c.attr, "name") {
			cfg = strings.Replace(saMinimal, "  name = \"CI\"\n", "  "+c.attr+"\n", 1)
		}
		writeConfig(t, dir, cfg)
		code, out := h.tf(dir, "plan", "-input=false")
		if code == 0 || !strings.Contains(strings.Join(strings.Fields(out), " "), c.msg) {
			t.Fatalf("%s: want a plan error mentioning %q (%d):\n%s", c.attr, c.msg, code, out)
		}
	}
	if h.api.count("POST") != 0 {
		t.Fatal("nothing must be sent")
	}
}

func TestEndToEndChangingTheProvidersOrganizationReplaces(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	h.apply(dir, saMinimal)
	h.env = append(h.env, "AUTHPROXY_ORGANIZATION=other")
	code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false")
	if code != 2 || !strings.Contains(out, "must be replaced") || !strings.Contains(out, `"acme" -> "other"`) {
		t.Fatalf("want a replacement (%d):\n%s", code, out)
	}
}

// identityProviders behaves like the dashboard's identity_providers_* for the fields the provider manages.
func (f *fakeAPI) identityProviders(w http.ResponseWriter, r *http.Request, parts []string, body map[string]any) {
	reply := func(status int, v any) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	str := func(v any, dflt string) string {
		if s, ok := v.(string); ok && s != "" {
			return s
		}
		return dflt
	}
	if sec, ok := body["clientSecret"].(string); ok && sec != "" {
		f.secrets = append(f.secrets, sec)
	}
	switch {
	case len(parts) == 3 && r.Method == http.MethodGet:
		reply(200, map[string]any{"identityProviders": []any{}})
	case len(parts) == 3 && r.Method == http.MethodPost:
		if d, ok := body["displayName"].(string); ok && utf16Len(d) > 60 {
			reply(400, map[string]any{"message": "displayName: String must contain at most 60 character(s)", "code": "validation_error"})
			return
		}
		slug := str(body["slug"], strings.ToLower(strings.ReplaceAll(body["name"].(string), " ", "-")))
		groups := []any{"groups"}
		if g, ok := body["groupsClaim"].([]any); ok && len(g) > 0 {
			groups = g
		}
		oidc := map[string]any{
			"issuer": strings.TrimRight(body["issuer"].(string), "/"), "clientId": body["clientId"], "scopes": str(body["scopes"], "openid email profile"),
			"displayName": str(body["displayName"], body["name"].(string)), "emailClaim": str(body["emailClaim"], "email"),
			"nameClaim": str(body["nameClaim"], "name"), "subClaim": str(body["subClaim"], "sub"),
			"assumeEmailVerified": body["assumeEmailVerified"] == true, "groupsClaim": groups,
			"useUserinfo": body["useUserinfo"] == true, "redirect": "per_idp", "backchannelLogout": false, "rpLogout": false,
			"idJag": false, "idJagAssumeEmailVerified": false,
		}
		var desc any
		if d := str(body["description"], ""); d != "" {
			desc = d
		}
		view := map[string]any{"id": "idp_" + slug, "slug": slug, "name": body["name"], "description": desc, "kind": "oidc",
			"builtIn": false, "oidc": oidc, "secretConfigured": true,
			"redirectUri":           "https://authproxy.app/_auth/callback/oidc/idp_" + slug,
			"backchannelLogoutUri":  "https://authproxy.app/_auth/backchannel-logout/idp_" + slug,
			"postLogoutRedirectUri": "https://authproxy.app/_auth/logged-out"}
		f.idps[slug] = view
		reply(200, map[string]any{"success": true, "identityProvider": view})
	case len(parts) == 4:
		view, ok := f.idps[parts[3]]
		if !ok {
			reply(404, map[string]any{"message": "Identity provider not found", "code": "not_found"})
			return
		}
		oidc := view["oidc"].(map[string]any)
		switch r.Method {
		case http.MethodGet:
			reply(200, map[string]any{"identityProvider": view})
		case http.MethodPatch:
			// As the update schema: displayName takes 60 characters at most (the create copies a name of up to 100).
			if d, ok := body["displayName"].(string); ok && utf16Len(d) > 60 {
				reply(400, map[string]any{"message": "displayName: String must contain at most 60 character(s)", "code": "validation_error"})
				return
			}
			// As idJagIssuerProblem: the ID-JAG issuer is on the login issuer's origin.
			if j, ok := body["idJagIssuer"].(string); ok {
				iss, _ := body["issuer"].(string)
				if iss == "" {
					iss = oidc["issuer"].(string)
				}
				if u, err := url.Parse(iss); err != nil || j != u.Scheme+"://"+u.Host {
					reply(400, map[string]any{"message": "The ID-JAG issuer must be on the login issuer's origin."})
					return
				}
			}
			// As identity-providers.ts: the issuer is stored without trailing slashes, a new issuer needs the secret
			// (assertSecretsFollowEndpoints), and redirectUri follows redirect.
			if iss, ok := body["issuer"].(string); ok && iss != "" {
				body["issuer"] = strings.TrimRight(iss, "/")
				if body["issuer"] != oidc["issuer"] && body["clientSecret"] == nil {
					reply(400, map[string]any{"message": "Re-enter the client secret when you change the issuer or the token endpoint, so it is never sent to a server it was not entered for"})
					return
				}
			}
			for k, v := range body {
				switch k {
				case "name":
					view["name"] = v
				case "description":
					if v == "" {
						v = nil
					}
					view["description"] = v
				case "clientSecret":
				default:
					if s, isStr := v.(string); isStr && s == "" {
						continue // omitted keeps, as the API's optionalText
					}
					if k == "idJagIssuer" && v == nil {
						delete(oidc, k)
						continue
					}
					oidc[k] = v
				}
			}
			if oidc["redirect"] == "shared" {
				view["redirectUri"] = "https://authproxy.app/_auth/callback/oidc"
			} else {
				view["redirectUri"] = "https://authproxy.app/_auth/callback/oidc/" + view["id"].(string)
			}
			reply(200, map[string]any{"success": true, "identityProvider": view})
		case http.MethodDelete:
			if r.URL.Query().Get("confirm") != parts[3] {
				reply(400, map[string]any{"message": "confirm doesn't name the target", "code": "confirmation_mismatch"})
				return
			}
			if f.inUse[parts[3]] {
				reply(409, map[string]any{"message": "Still attached to 1 site (blog): detach it first", "code": "in_use"})
				return
			}
			delete(f.idps, parts[3])
			reply(200, map[string]any{"success": true})
		}
	}
}
