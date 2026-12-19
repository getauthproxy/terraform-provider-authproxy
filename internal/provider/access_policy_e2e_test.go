package provider

import (
	"strings"
	"testing"
)

const policyFull = `
resource "authproxy_access_policy" "staff" {
  slug        = "staff"
  name        = "Staff"
  description = "Employees from the office"
  rules = {
    emails  = ["alice@acme.com", "bob@acme.com"]
    domains = ["acme.com"]
    require_identity_providers = [
      { identity_provider = "okta" },
      { identity_provider = "microsoft", tenants = ["11111111-2222-3333-4444-555555555555"] },
    ]
    ip_ranges = { in = ["203.0.113.0/24"] }
    countries = { not_in = ["KP"] }
    groups    = { identity_provider = "okta", groups = ["eng", "ops"] }
    claim     = { identity_provider = "okta", path = ["department"], values = ["R&D"] }
    github    = { orgs = ["acme"] }
  }
}
`

const policyMinimal = `
resource "authproxy_access_policy" "staff" {
  slug  = "staff"
  name  = "Staff"
  rules = {
    emails = ["alice@acme.com"]
  }
}
`

func rulesOf(b map[string]any) map[string]any {
	r, _ := b["rules"].(map[string]any)
	return r
}

// policyPrerequisites: the OIDC provider the rules name (the fake doesn't check references).
func policyPrerequisites(h *harness) {
	h.ensure("identity-providers", "okta", map[string]any{"name": "Okta", "issuer": "https://acme.okta.com",
		"clientId": "0oa123", "clientSecret": "s3cret"})
}

func TestEndToEndAccessPolicyLifecycle(t *testing.T) {
	h := newHarness(t)
	policyPrerequisites(h)
	dir := t.TempDir()

	h.apply(dir, policyFull)
	post, body := h.lastRequest("POST")
	rules := rulesOf(body)
	if !strings.HasPrefix(post, "POST "+h.path("access-policies?")) || body["effect"] != "allow" || len(rules["emails"].([]any)) != 2 {
		t.Fatalf("create: %s", post)
	}
	if ip := rules["ipRanges"].(map[string]any); ip["in"] == nil || ip["notIn"] != nil {
		t.Fatalf("ip ranges: %v", rules["ipRanges"])
	}
	if c := rules["countries"].(map[string]any); c["notIn"] == nil {
		t.Fatalf("countries: %v", rules["countries"])
	}
	if code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false"); code != 0 {
		t.Fatalf("no changes expected after create (%d):\n%s", code, out)
	}

	// Removing conditions sends them as null (removed), and the lists as empty: the API keeps what is omitted.
	h.apply(dir, policyMinimal)
	patch, b := h.lastRequest("PATCH")
	rules = rulesOf(b)
	for _, k := range []string{"ipRanges", "countries", "groups", "claim", "github"} {
		if v, present := rules[k]; !present || v != nil {
			t.Fatalf("%s must be sent as null: %s", k, patch)
		}
	}
	if len(rules["domains"].([]any)) != 0 || len(rules["requireIdentityProviders"].([]any)) != 0 || b["description"] != "" {
		t.Fatalf("lists and description must be reset: %s", patch)
	}
	if code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false"); code != 0 {
		t.Fatalf("no changes expected (%d):\n%s", code, out)
	}

	// A deny.
	h.apply(dir, strings.Replace(policyMinimal, `name  = "Staff"`, `name  = "Staff"
  effect = "deny"`, 1))
	if _, b := h.lastRequest("PATCH"); b["effect"] != "deny" {
		t.Fatalf("effect: %v", b)
	}

	// Drift: an email added in the dashboard shows.
	h.mustCall("PATCH", h.path("access-policies/staff"), map[string]any{"rules": map[string]any{
		"emails": []any{"alice@acme.com", "mallory@evil.example"}}})
	code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false")
	if code != 2 || !strings.Contains(out, "mallory@evil.example") {
		t.Fatalf("drift (%d):\n%s", code, out)
	}
	h.apply(dir, policyFull)

	// Import elsewhere: nothing to change.
	other := t.TempDir()
	writeConfig(t, other, policyFull)
	if code, out := h.tf(other, "import", "-input=false", "authproxy_access_policy.staff", h.org+"/staff"); code != 0 {
		t.Fatalf("import (%d):\n%s", code, out)
	}
	if code, out := h.tf(other, "plan", "-detailed-exitcode", "-input=false"); code != 0 {
		t.Fatalf("no changes expected after import (%d):\n%s", code, out)
	}

	// Attached: the delete's 409 shows; then it goes, with confirm.
	h.setInUse("access-policies", "accessPolicy", "staff", true)
	if code, out := h.tf(dir, "destroy", "-auto-approve", "-input=false"); code == 0 || !strings.Contains(strings.Join(strings.Fields(out), " "), "in_use") {
		t.Fatalf("want in_use (%d):\n%s", code, out)
	}
	h.setInUse("access-policies", "accessPolicy", "staff", false)
	if code, out := h.tf(dir, "destroy", "-auto-approve", "-input=false"); code != 0 {
		t.Fatalf("destroy (%d):\n%s", code, out)
	}
	if del, _ := h.lastRequest("DELETE"); !strings.HasPrefix(del, "DELETE "+h.path("access-policies/staff?confirm=staff")) {
		t.Fatalf("delete: %s", del)
	}
}

func TestEndToEndAccessPolicyThisVersionCannotExpressIsNotRewritten(t *testing.T) {
	for _, c := range []struct {
		name     string
		viaAPI   map[string]any            // the change, made through the API (both modes)
		fakeOnly func(view map[string]any) // or a state only the fake can hold (rows older than the API)
		msg      string
	}{
		{"number claim value", map[string]any{"rules": map[string]any{
			"claim": map[string]any{"identityProvider": "okta", "path": []any{"level"}, "values": []any{3}}}}, nil, "isn't a string"},
		{"not editable", nil, func(v map[string]any) { v["rulesEditable"] = false }, "not editable"},
		{"unknown effect", nil, func(v map[string]any) { v["effect"] = "unknown" }, "effect this provider doesn't know"},
		{"unknown condition", nil, func(v map[string]any) {
			v["rules"].(map[string]any)["deviceTrust"] = map[string]any{"managed": true}
		}, "conditions this provider doesn't know (deviceTrust)"},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t)
			if c.fakeOnly != nil {
				h.skipInContract("the API never writes this; old or hand-edited rows can")
			}
			policyPrerequisites(h)
			dir := t.TempDir()
			h.apply(dir, policyMinimal)
			patches := h.count("PATCH")
			if c.viaAPI != nil {
				h.mustCall("PATCH", h.path("access-policies/staff"), c.viaAPI)
			} else {
				h.api.mu.Lock()
				c.fakeOnly(h.api.policies["staff"])
				h.api.mu.Unlock()
			}
			code, out := h.tf(dir, "apply", "-auto-approve", "-input=false")
			if code == 0 || !strings.Contains(strings.Join(strings.Fields(out), " "), c.msg) {
				t.Fatalf("want an error mentioning %q (%d):\n%s", c.msg, code, out)
			}
			if h.count("PATCH") != patches {
				t.Fatal("the policy must not be rewritten")
			}
		})
	}
}

func TestEndToEndAccessPolicyPlanChecks(t *testing.T) {
	h := newHarness(t)
	for _, c := range []struct{ rules, msg string }{
		{`emails = ["Alice@acme.com"]`, "lowercase"},
		{`ip_ranges = { in = ["10.0.0.0/8"], not_in = ["10.1.0.0/16"] }`, "not both"},
		{`ip_ranges = {}`, "not both"},
		{`countries = { in = ["fr"] }`, "uppercase country"},
		{`require_identity_providers = [{ identity_provider = "microsoft", tenants = [] }]`, "rather than empty"},
		{`require_identity_providers = [{ identity_provider = "microsoft", tenants = ["NOT-A-GUID"] }]`, "tenant id"},
		{`claim = { identity_provider = "okta", path = ["dept"], values = [] }`, "at least one value"},
		{`github = { orgs = ["Acme"] }`, "lowercase"},
		{`ip_ranges = { in = ["10.0.0.0/8"], not_in = [] }`, "rather than empty"},
		{`countries = { in = [], not_in = ["KP"] }`, "rather than empty"},
		{`github = {}`, "at least one organization or team"},
		{`github = { orgs = [], teams = [] }`, "at least one organization or team"},
		{`claim = { identity_provider = "okta", path = ["dept"], values = ["eng", "eng"] }`, "listed twice"},
		{`claim = { identity_provider = "google", path = ["hd"], values = ["Acme.com"] }`, "lowercase and without spaces"},
		{`require_identity_providers = [{ identity_provider = "microsoft" }, { identity_provider = "microsoft", tenants = ["11111111-2222-3333-4444-555555555555"] }]`, "listed twice"},
		{`require_identity_providers = [{ identity_provider = "idp1" }, { identity_provider = "idp2" }, { identity_provider = "idp3" }, { identity_provider = "idp4" }, { identity_provider = "idp5" }, { identity_provider = "idp6" }, { identity_provider = "idp7" }, { identity_provider = "idp8" }, { identity_provider = "idp9" }, { identity_provider = "idp10" }, { identity_provider = "idp11" }]`, "10 at most"},
		{`claim = { identity_provider = "okta", path = ["a", "b", "c", "d", "e"], values = ["x"] }`, "4 at most"},
		{`claim = { identity_provider = "okta", path = [" dept"], values = ["x"] }`, "start or end with whitespace"},
		{`groups = { identity_provider = "okta", groups = ["` + strings.Repeat("é", 129) + `"] }`, "256 bytes"},
	} {
		dir := t.TempDir()
		writeConfig(t, dir, `
resource "authproxy_access_policy" "p" {
  name  = "P"
  rules = {
    `+c.rules+`
  }
}
`)
		code, out := h.tf(dir, "plan", "-input=false")
		if code == 0 || !strings.Contains(strings.Join(strings.Fields(out), " "), c.msg) {
			t.Fatalf("%s: want a plan error mentioning %q (%d):\n%s", c.rules, c.msg, code, out)
		}
	}
	dir := t.TempDir()
	writeConfig(t, dir, strings.Replace(policyMinimal, `name  = "Staff"`, `name  = "Staff"
  effect = "block"`, 1))
	if code, out := h.tf(dir, "plan", "-input=false"); code == 0 || !strings.Contains(out, "allow, deny") {
		t.Fatalf("effect (%d):\n%s", code, out)
	}
	if h.count("POST") != 0 {
		t.Fatal("nothing must be sent")
	}
}

func TestEndToEndAccessPolicyInAHiddenOrganizationIsAnError(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	h.apply(dir, policyMinimal)
	h.hideOrg(true)
	code, out := h.tf(dir, "plan", "-input=false")
	if code == 0 || !strings.Contains(strings.Join(strings.Fields(out), " "), `can't find the organization "`+h.org+`"`) || strings.Contains(out, "will be created") {
		t.Fatalf("want an error, not a re-create (%d):\n%s", code, out)
	}
}

func TestEndToEndAccessPolicyDeletedOutsideIsCreatedAgain(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	h.apply(dir, policyMinimal)
	h.deleteOutside("access-policies", "staff")
	if code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false"); code != 2 || !strings.Contains(out, "will be created") {
		t.Fatalf("want a create (%d):\n%s", code, out)
	}
	h.apply(dir, policyMinimal)
	if _, b := h.lastRequest("POST"); b["slug"] != "staff" {
		t.Fatalf("re-create: %v", b)
	}
	if code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false"); code != 0 {
		t.Fatalf("no changes expected (%d):\n%s", code, out)
	}
}
