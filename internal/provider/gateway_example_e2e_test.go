package provider

import (
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The guide's gateway, applied as the guide says: without the OAuth app, then with it; nothing left to plan after each, no
// secret in the state, and nothing left in AuthProxy after a destroy.
func TestEndToEndGatewayExample(t *testing.T) {
	h := newHarness(t)
	if out, _ := exec.Command(h.tfPath, "version").Output(); strings.HasPrefix(string(out), "Terraform v1.11.0") {
		t.Skip("Terraform 1.11.0 can't take a variable that is both sensitive and ephemeral (fixed in 1.11.1)")
	}
	raw, err := os.ReadFile(filepath.Join(examplesDir, "guides", "mcp-gateway", "main.tf"))
	must(t, err)
	dir := t.TempDir()
	h.env = append(h.env, "TF_VAR_wiki_token=wiki-s3cret", "TF_VAR_siem_url=https://siem.example.com/siem-s3cret")
	out := h.apply(dir, string(raw))
	if !strings.Contains(out, "/_auth/connect/callback/") {
		t.Fatalf("no redirect URI to register:\n%s", out)
	}
	h.planIsEmpty(dir)
	h.env = append(h.env, "TF_VAR_github_client_id=Iv1.abc", "TF_VAR_github_client_secret=github-s3cret")
	h.apply(dir, string(raw))
	h.planIsEmpty(dir)
	if p := h.mustCall(http.MethodGet, h.path("connection-providers/gateway-github"), nil)["connectionProvider"].(map[string]any); p["secretConfigured"] != true {
		t.Fatalf("the GitHub client: %v", p)
	}
	if strings.Contains(readState(t, dir), "s3cret") {
		t.Fatal("a secret is in the state")
	}
	servers := h.heldSite("team-gateway")["mcpServers"].([]any)
	if len(servers) != 2 {
		t.Fatalf("servers: %v", servers)
	}
	// The wiki's write rule names what everybody may use, not what they may not: a tool with any other name stays closed.
	for _, x := range servers {
		v := x.(map[string]any)
		if v["slug"] != "gateway-wiki" {
			continue
		}
		rule := v["toolRules"].([]any)[0].(map[string]any)
		if tools := rule["tools"].([]any); len(tools) != 1 || tools[0] != "*" || len(rule["except"].([]any)) == 0 || len(rule["policies"].([]any)) != 2 {
			t.Fatalf("the wiki's rule: %v", rule)
		}
	}
	if code, out := h.tf(dir, "destroy", "-auto-approve", "-input=false"); code != 0 {
		t.Fatalf("destroy (%d):\n%s", code, out)
	}
	for _, left := range []string{"sites/team-gateway", "access-policies/platform-team", "connection-providers/gateway-github", "mcp-servers/gateway-wiki",
		"service-accounts/gateway-deploy", "export-destinations/gateway-siem", "rate-limit-policies/gateway-per-person"} {
		if code, _ := h.call(http.MethodGet, h.path(left), nil); code != 404 {
			t.Errorf("destroy left %s (%d)", left, code)
		}
	}
}
