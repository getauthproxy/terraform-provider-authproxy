package provider

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func rlpConfig(body string) string {
	return `
resource "authproxy_rate_limit_policy" "api" {
  slug = "api"
  name = "API callers"` + body + `
}
`
}

// rlpInUse makes a service account use the policy (its delete then answers 409 in_use), or removes that account.
func rlpInUse(h *harness, slug string, on bool) {
	h.t.Helper()
	if !h.contract {
		h.api.mu.Lock()
		h.api.inUse[slug] = on
		h.api.mu.Unlock()
		return
	}
	user := "tf-rl-user"
	if !on {
		h.mustCall("DELETE", h.path("service-accounts/"+user+"?confirm="+user), nil)
		return
	}
	h.mustCall("POST", h.path("service-accounts"), map[string]any{"name": "Rate-limited", "slug": user, "scopes": "mcp:use"})
	h.mustCall("PATCH", h.path("service-accounts/"+user), map[string]any{"rateLimitPolicy": slug})
	h.t.Cleanup(func() { h.call("DELETE", h.path("service-accounts/"+user+"?confirm="+user), nil) }) // before the destroys
}

func TestEndToEndRateLimitPolicyLifecycle(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	h.apply(dir, rlpConfig("\n  description = \"Per caller\"\n  requests_per_minute = 60\n  requests_per_day = 10000"))
	post, b := h.lastRequest("POST")
	if !strings.HasPrefix(post, "POST "+h.path("rate-limit-policies?")) ||
		b["requestsPerMinute"] != float64(60) || b["requestsPerDay"] != float64(10000) || b["description"] != "Per caller" {
		t.Fatalf("create: %v", b)
	}
	if _, sent := b["requestsPerHour"]; sent {
		t.Fatalf("an unset limit isn't sent on create: %v", b)
	}
	if code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false"); code != 0 {
		t.Fatalf("no changes expected (%d):\n%s", code, out)
	}

	// A limit removed from the configuration is removed (sent as null); the description is cleared.
	h.apply(dir, rlpConfig("\n  requests_per_hour = 1000\n  requests_per_day = 10000"))
	_, b = h.lastRequest("PATCH")
	if v, sent := b["requestsPerMinute"]; !sent || v != nil || b["requestsPerHour"] != float64(1000) || b["description"] != "" {
		t.Fatalf("update: %v", b)
	}
	if code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false"); code != 0 {
		t.Fatalf("no changes expected (%d):\n%s", code, out)
	}
	if raw, _ := os.ReadFile(filepath.Join(dir, "terraform.tfstate")); !strings.Contains(string(raw), `"description": "",`) ||
		!strings.Contains(string(raw), `"requests_per_minute": null`) {
		t.Fatalf("state:\n%s", raw)
	}

	// Drift shows.
	h.mustCall("PATCH", h.path("rate-limit-policies/api"), map[string]any{"requestsPerWeek": 50000})
	if code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false"); code != 2 || !strings.Contains(flat(out), "requests_per_week = 50000 -> null") {
		t.Fatalf("drift (%d):\n%s", code, out)
	}
	h.apply(dir, rlpConfig("\n  requests_per_hour = 1000\n  requests_per_day = 10000"))

	// Import elsewhere: nothing to change.
	other := t.TempDir()
	writeConfig(t, other, rlpConfig("\n  requests_per_hour = 1000\n  requests_per_day = 10000"))
	if code, out := h.tf(other, "import", "-input=false", "authproxy_rate_limit_policy.api", h.org+"/api"); code != 0 {
		t.Fatalf("import (%d):\n%s", code, out)
	}
	if code, out := h.tf(other, "plan", "-detailed-exitcode", "-input=false"); code != 0 {
		t.Fatalf("no changes after import (%d):\n%s", code, out)
	}
	h.tf(other, "state", "rm", "authproxy_rate_limit_policy.api")

	// In use: the delete's 409 is shown, the policy stays.
	rlpInUse(h, "api", true)
	code, out := h.tf(dir, "destroy", "-auto-approve", "-input=false")
	if code == 0 || !strings.Contains(flat(out), "in_use") {
		t.Fatalf("want the in_use error (%d):\n%s", code, out)
	}
	rlpInUse(h, "api", false)
	if code, out := h.tf(dir, "destroy", "-auto-approve", "-input=false"); code != 0 {
		t.Fatalf("destroy (%d):\n%s", code, out)
	}
	if del, _ := h.lastRequest("DELETE"); !strings.HasPrefix(del, "DELETE "+h.path("rate-limit-policies/api?confirm=api")) {
		t.Fatalf("delete: %s", del)
	}
}

func TestEndToEndRateLimitPolicyDeletedOutsideIsCreatedAgain(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	h.apply(dir, rlpConfig("\n  requests_per_minute = 60"))
	h.deleteOutside("rate-limit-policies", "api")
	if code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false"); code != 2 || !strings.Contains(out, "will be created") {
		t.Fatalf("want a create (%d):\n%s", code, out)
	}
	h.apply(dir, rlpConfig("\n  requests_per_minute = 60"))
	if code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false"); code != 0 {
		t.Fatalf("no changes expected (%d):\n%s", code, out)
	}
}

func TestEndToEndRateLimitPolicyPlanChecks(t *testing.T) {
	h := newHarness(t)
	for _, c := range []struct{ body, msg string }{
		{"", "Set at least one of requests_per_minute"},
		{"\n  requests_per_minute = 0", "must be from 1 to 100000"},
		{"\n  requests_per_minute = 100001", "must be from 1 to 100000"},
		{"\n  requests_per_month = 1000000001", "must be from 1 to 1000000000"},
		{"\n  requests_per_hour = 10\n  description = \" padded\"", "whitespace"},
	} {
		dir := t.TempDir()
		writeConfig(t, dir, rlpConfig(c.body))
		code, out := h.tf(dir, "plan", "-input=false")
		if code == 0 || !strings.Contains(flat(out), c.msg) {
			t.Fatalf("%q: want a plan error mentioning %q (%d):\n%s", c.body, c.msg, code, out)
		}
	}
	if h.count("POST") != 0 {
		t.Fatal("nothing must be sent")
	}
}

// A limit unknown at plan time that turns out null at apply: the apply fails before anything is sent (the server
// would answer 422), as the plan does for a configuration without a limit.
func TestEndToEndRateLimitPolicyLimitNullAtApplyIsRefusedBeforeSending(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	writeConfig(t, dir, `
resource "terraform_data" "later" {}
`+rlpConfig("\n  requests_per_minute = terraform_data.later.id == \"\" ? 60 : null"))
	code, out := h.tf(dir, "apply", "-auto-approve", "-input=false")
	if code == 0 || !strings.Contains(flat(out), "Set at least one of requests_per_minute") {
		t.Fatalf("want an apply error naming the missing limit (%d):\n%s", code, out)
	}
	if h.count("POST") != 0 {
		t.Fatal("nothing must be sent")
	}
}

func TestEndToEndRateLimitPolicyInAHiddenOrganizationIsAnError(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	h.apply(dir, rlpConfig("\n  requests_per_minute = 60"))
	h.hideOrg(true)
	code, out := h.tf(dir, "plan", "-input=false")
	if code == 0 || !strings.Contains(flat(out), `can't find the organization "`+h.org+`"`) || strings.Contains(out, "will be created") {
		t.Fatalf("want an error, not a re-create (%d):\n%s", code, out)
	}
}
