package provider

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func rcConfig(body string) string {
	return `
resource "authproxy_registered_client" "cli" {
  slug = "cli"
  name = "Acme CLI"` + body + `
}
`
}

func rcNoChanges(t *testing.T, h *harness, dir, when string) {
	t.Helper()
	if code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false"); code != 0 {
		t.Fatalf("%s: no changes expected (%d):\n%s", when, code, out)
	}
}

func TestEndToEndRegisteredClientLifecycle(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	cfg := "\n  client_type = \"public\"\n  description = \"The CLI\"\n  redirect_uris = [\"http://127.0.0.1:8976/callback\", \"com.acme.cli:/cb\"]"
	h.apply(dir, rcConfig(cfg))
	post, b := h.lastRequest("POST")
	if !strings.HasPrefix(post, "POST "+h.path("registered-clients?")) || b["clientType"] != "public" || b["description"] != "The CLI" ||
		len(b["redirectUris"].([]any)) != 2 || len(b["grantTypes"].([]any)) != 2 {
		t.Fatalf("create: %v", b)
	}
	rcNoChanges(t, h, dir, "after create")
	raw, _ := os.ReadFile(filepath.Join(dir, "terraform.tfstate"))
	if !strings.Contains(string(raw), `"client_id": "ap_pc_`) {
		t.Fatalf("state: the client_id:\n%s", raw)
	}

	// The device code grant only, no redirect URI: everything is sent (an omitted field would be kept).
	h.apply(dir, rcConfig("\n  client_type = \"public\"\n  grant_types = [\"urn:ietf:params:oauth:grant-type:device_code\", \"refresh_token\"]"))
	_, b = h.lastRequest("PATCH")
	if len(b["redirectUris"].([]any)) != 0 || len(b["grantTypes"].([]any)) != 2 || b["description"] != "" {
		t.Fatalf("update: %v", b)
	}
	if _, sent := b["clientType"]; sent {
		t.Fatalf("the type never goes in an update: %v", b)
	}
	rcNoChanges(t, h, dir, "after the device grant")
	final := "\n  client_type = \"public\"\n  grant_types = [\"urn:ietf:params:oauth:grant-type:device_code\", \"refresh_token\"]"

	// Drift shows.
	h.mustCall("PATCH", h.path("registered-clients/cli"), map[string]any{"name": "Renamed"})
	if code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false"); code != 2 || !strings.Contains(flat(out), `"Renamed" -> "Acme CLI"`) {
		t.Fatalf("drift (%d):\n%s", code, out)
	}
	h.apply(dir, rcConfig(final))

	// Import elsewhere: nothing to change.
	other := t.TempDir()
	writeConfig(t, other, rcConfig(final))
	if code, out := h.tf(other, "import", "-input=false", "authproxy_registered_client.cli", h.org+"/cli"); code != 0 {
		t.Fatalf("import (%d):\n%s", code, out)
	}
	rcNoChanges(t, h, other, "after import")
	h.tf(other, "state", "rm", "authproxy_registered_client.cli")

	// A type change replaces it.
	writeConfig(t, dir, rcConfig("\n  client_type = \"confidential\"\n  grant_types = [\"urn:ietf:params:oauth:grant-type:device_code\"]"))
	if code, out := h.tf(dir, "plan", "-input=false"); code != 0 || !strings.Contains(flat(out), "must be replaced") {
		t.Fatalf("type change (%d):\n%s", code, out)
	}

	// In use: the delete's 409 is shown.
	h.setInUse("registered-clients", "registeredClient", "cli", true)
	code, out := h.tf(dir, "destroy", "-auto-approve", "-input=false")
	if code == 0 || !strings.Contains(flat(out), "in_use") {
		t.Fatalf("want the in_use error (%d):\n%s", code, out)
	}
	h.setInUse("registered-clients", "registeredClient", "cli", false)
	if code, out := h.tf(dir, "destroy", "-auto-approve", "-input=false"); code != 0 {
		t.Fatalf("destroy (%d):\n%s", code, out)
	}
	if del, _ := h.lastRequest("DELETE"); !strings.HasPrefix(del, "DELETE "+h.path("registered-clients/cli?confirm=cli")) {
		t.Fatalf("delete: %s", del)
	}
}

// A confidential client: the plan warns that its generated secret isn't stored, and it never reaches state.
func TestEndToEndRegisteredClientConfidentialSecretNotStored(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	writeConfig(t, dir, rcConfig("\n  client_type = \"confidential\"\n  redirect_uris = [\"https://app.example.com/callback\"]"))
	code, out := h.tf(dir, "apply", "-auto-approve", "-input=false")
	if code != 0 || !strings.Contains(flat(out), "The client secret isn't stored by Terraform") {
		t.Fatalf("want the warning (%d):\n%s", code, out)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "terraform.tfstate"))
	if strings.Contains(string(raw), "ap_pcs_") || strings.Contains(string(raw), "clientSecret") {
		t.Fatalf("no secret in state:\n%s", raw)
	}
	rcNoChanges(t, h, dir, "after create")
	// An edit doesn't warn again.
	writeConfig(t, dir, rcConfig("\n  client_type = \"confidential\"\n  description = \"Server\"\n  redirect_uris = [\"https://app.example.com/callback\"]"))
	if code, out := h.tf(dir, "plan", "-input=false"); code != 0 || strings.Contains(flat(out), "isn't stored") {
		t.Fatalf("no warning on an edit (%d):\n%s", code, out)
	}
}

func TestEndToEndRegisteredClientDeletedOutsideIsCreatedAgain(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	cfg := rcConfig("\n  client_type = \"public\"\n  redirect_uris = [\"http://localhost:8976/cb\"]")
	h.apply(dir, cfg)
	h.deleteOutside("registered-clients", "cli")
	h.apply(dir, cfg)
	if h.count("POST") != 2 {
		t.Fatalf("re-created: %d creates", h.count("POST"))
	}
	rcNoChanges(t, h, dir, "after the re-create")
}

func TestEndToEndRegisteredClientPlanChecks(t *testing.T) {
	h := newHarness(t)
	for _, c := range []struct{ body, msg string }{
		{"\n  client_type = \"public\"", "the authorization code grant needs at least one redirect URI"},
		{"\n  client_type = \"public\"\n  grant_types = [\"refresh_token\"]", "allow the authorization code grant, the device code grant"},
		{"\n  client_type = \"public\"\n  grant_types = [\"urn:ietf:params:oauth:grant-type:jwt-bearer\"]", "needs a confidential client"},
		{"\n  client_type = \"public\"\n  redirect_uris = [\"https://a.example.com/cb\", \"https://a.example.com/cb\"]", "is listed twice"},
		{"\n  client_type = \"confidential\"\n  redirect_uris = [\"com.acme.app:/cb\"]", "only public clients may use an app scheme"},
		{"\n  client_type = \"public\"\n  redirect_uris = [\"http://app.example.com/cb\"]", "allowed only on 127.0.0.1"},
		{"\n  client_type = \"public\"\n  redirect_uris = [\"https://app.example.com/cb#x\"]", "has no fragment"},
		{"\n  client_type = \"public\"\n  redirect_uris = [\"https://*.example.com/cb\"]", "has no wildcard"},
		{"\n  client_type = \"public\"\n  redirect_uris = [\"myapp:/cb\"]", "reverse-domain form"},
		{"\n  client_type = \"public\"\n  grant_types = [\"implicit\"]", "must be one of"},
		{"\n  client_type = \"public\"\n  grant_types = []", "needs at least 1 element"},
		{"\n  client_type = \"service\"", "must be one of"},
	} {
		dir := t.TempDir()
		writeConfig(t, dir, rcConfig(c.body))
		code, out := h.tf(dir, "plan", "-input=false")
		if code == 0 || !strings.Contains(flat(out), c.msg) {
			t.Fatalf("%q: want a plan error mentioning %q (%d):\n%s", c.body, c.msg, code, out)
		}
	}
	if h.count("POST") != 0 {
		t.Fatal("nothing must be sent")
	}
}

func TestEndToEndRegisteredClientInAHiddenOrganizationIsAnError(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	h.apply(dir, rcConfig("\n  client_type = \"public\"\n  redirect_uris = [\"http://localhost:8976/cb\"]"))
	h.hideOrg(true)
	code, out := h.tf(dir, "plan", "-input=false")
	if code == 0 || !strings.Contains(flat(out), "can't find the organization") {
		t.Fatalf("want an error, not a re-create (%d):\n%s", code, out)
	}
	h.hideOrg(false)
}
