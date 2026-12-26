package provider

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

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
	h.ensure("rate-limit-policies", "ci-limits", map[string]any{"name": "CI limits", "requestsPerMinute": 60})
	dir := t.TempDir()

	// Create: one POST, then the PATCH that sets the rate-limit policy (the create takes none).
	h.apply(dir, saFull)
	post, body := h.lastRequest("POST")
	if !strings.HasPrefix(post, "POST "+h.path("service-accounts?")) || body["slug"] != "ci" || body["scopes"] != "mcp:use api:deploy" || body["description"] != "Deploys" {
		t.Fatalf("create: %s", post)
	}
	if _, b := h.lastRequest("PATCH"); b["rateLimitPolicy"] != "ci-limits" {
		t.Fatalf("rate-limit policy not set: %v", b)
	}
	code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false")
	if code != 0 {
		t.Fatalf("no changes expected after create (%d):\n%s", code, out)
	}
	_, out = h.tf(dir, "state", "show", "authproxy_service_account.ci")
	flat := strings.Join(strings.Fields(out), " ")
	for _, want := range []string{`id = "` + h.org + `/ci"`, `organization = "` + h.org + `"`, `service_account_id = "`} {
		if !strings.Contains(flat, want) {
			t.Fatalf("state lacks %s:\n%s", want, out)
		}
	}

	// Removing optional fields sends their defaults: the API keeps an omitted field.
	h.apply(dir, saMinimal)
	patch, b := h.lastRequest("PATCH")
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
	h.mustCall("PATCH", h.path("service-accounts/ci"), map[string]any{"name": "Renamed in the dashboard"})
	code, out = h.tf(dir, "plan", "-detailed-exitcode", "-input=false")
	if code != 2 || !strings.Contains(out, `"Renamed in the dashboard" -> "CI"`) {
		t.Fatalf("drift not shown (%d):\n%s", code, out)
	}
	h.apply(dir, saMinimal)

	// Import into another root, by id: then nothing to change.
	other := t.TempDir()
	writeConfig(t, other, saMinimal)
	if code, out := h.tf(other, "import", "-input=false", "authproxy_service_account.ci", h.org+"/ci"); code != 0 {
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
  identity = { organization = "`+h.org+`", slug = "ci" }
}
`)
	if code, out := h.tf(third, "plan", "-input=false"); h.importsByIdentity() && (code != 0 || !strings.Contains(out, "1 to import, 0 to add, 0 to change, 0 to destroy")) {
		t.Fatalf("import by identity (%d):\n%s", code, out)
	}

	// Gone remotely: planned for creation again.
	h.deleteOutside("service-accounts", "ci")
	if code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false"); code != 2 || !strings.Contains(out, "will be created") {
		t.Fatalf("a deleted account must be planned for creation (%d):\n%s", code, out)
	}
	h.apply(dir, saMinimal) // created again

	// Destroy: DELETE with confirm = the slug.
	if code, out := h.tf(dir, "destroy", "-auto-approve", "-input=false"); code != 0 {
		t.Fatalf("destroy (%d):\n%s", code, out)
	}
	del, _ := h.lastRequest("DELETE")
	if !strings.HasPrefix(del, "DELETE "+h.path("service-accounts/ci?confirm=ci")) {
		t.Fatalf("delete: %s", del)
	}
	if code, _ := h.call("GET", h.path("service-accounts/ci"), nil); code != 404 {
		t.Fatalf("not deleted: GET answered %d", code)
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
	if n := h.count("GET") + h.count("POST"); n != 0 {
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
	if h.count("POST") != 0 {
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
	h.hideOrg(true)
	code, out := h.tf(dir, "plan", "-input=false")
	flat := strings.Join(strings.Fields(out), " ")
	if code == 0 || !strings.Contains(flat, `can't find the organization "`+h.org+`"`) || strings.Contains(out, "will be created") {
		t.Fatalf("want an error, not a re-create (%d):\n%s", code, out)
	}
	code, out = h.tf(dir, "destroy", "-auto-approve", "-input=false", "-refresh=false")
	if code == 0 || !strings.Contains(strings.Join(strings.Fields(out), " "), `can't find the organization "`+h.org+`"`) {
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
	h.deleteOutside("service-accounts", "ci")
	if code, out := h.tf(dir, "destroy", "-auto-approve", "-input=false", "-refresh=false"); code != 0 {
		t.Fatalf("destroy (%d):\n%s", code, out)
	}
	if del, _ := h.lastRequest("DELETE"); !strings.HasPrefix(del, "DELETE "+h.path("service-accounts/ci?confirm=ci")) {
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
		{`name = "\uFEFFCI"`, "whitespace"}, // zod's trim() strips U+FEFF; Go's TrimSpace doesn't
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
	if h.count("POST") != 0 {
		t.Fatal("nothing must be sent")
	}
}

func TestEndToEndChangingTheProvidersOrganizationReplaces(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	h.apply(dir, saMinimal)
	h.env = append(h.env, "AUTHPROXY_ORGANIZATION=other")
	code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false")
	if code != 2 || !strings.Contains(out, "must be replaced") || !strings.Contains(out, `"`+h.org+`" -> "other"`) {
		t.Fatalf("want a replacement (%d):\n%s", code, out)
	}
}
