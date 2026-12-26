package provider

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The rotation of the guide: a token about to end warns through the example's check, the next one overlaps with it, and the
// warning goes with the old token. No token's value reaches the state.
func TestEndToEndServiceTokenRotation(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	example, err := os.ReadFile(filepath.Join(examplesDir, "data-sources", "authproxy_service_account_tokens", "data-source.tf"))
	must(t, err)
	cfg := "resource \"authproxy_service_account\" \"deploy\" {\n  name = \"Deploy\"\n  slug = \"deploy\"\n}\n" +
		strings.Replace(string(example), `= "deploy"`, "= authproxy_service_account.deploy.slug", 1)
	mint := func(name string, days int) (value, id string) {
		out := h.mustCall(http.MethodPost, h.path("service-accounts/deploy/tokens"), map[string]any{"name": name, "expiresInDays": days})
		return out["revealedCredential"].(string), out["tokenId"].(string)
	}
	plan := func(warns bool) {
		t.Helper()
		if code, out := h.tf(dir, "plan", "-input=false"); code != 0 || strings.Contains(oneLine(out), "ends within 14 days") != warns {
			t.Fatalf("want a warning: %v (%d):\n%s", warns, code, out)
		}
	}
	h.apply(dir, cfg)
	plan(false)
	oldValue, oldID := mint("deploy-q1", 7)
	plan(true)
	newValue, _ := mint("deploy-q2", 90)
	plan(true) // the old one still works, and still ends
	h.apply(dir, cfg)
	if st := readState(t, dir); strings.Contains(st, oldValue) || strings.Contains(st, newValue) || !strings.Contains(st, oldID) {
		t.Fatalf("state:\n%s", st)
	}
	h.mustCall(http.MethodPost, h.path("service-accounts/deploy/tokens/revoke"), map[string]any{"tokenId": oldID})
	plan(false)
	h.apply(dir, cfg)
	tokens := stateAttributes(t, dir, "data", "authproxy_service_account_tokens", "deploy")["tokens"].([]any)
	if len(tokens) != 1 || tokens[0].(map[string]any)["name"] != "deploy-q2" {
		t.Fatalf("tokens: %v", tokens)
	}
	if end, err := time.Parse(time.RFC3339, tokens[0].(map[string]any)["expires_at"].(string)); err != nil || time.Until(end) < 80*24*time.Hour {
		t.Fatalf("expires_at: %v %v", end, err)
	}
	// A service account that isn't there is an error, not an empty list.
	writeConfig(t, dir, cfg+"data \"authproxy_service_account_tokens\" \"none\" {\n  service_account = \"nobody\"\n}\n")
	if code, out := h.tf(dir, "plan", "-input=false"); code == 0 || !strings.Contains(oneLine(out), "Could not read the service account's tokens") {
		t.Fatalf("(%d):\n%s", code, out)
	}
}
