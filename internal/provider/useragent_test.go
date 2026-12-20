package provider

import (
	"os"
	"runtime"
	"strings"
	"testing"
)

func envOf(pairs map[string]string) func(string) string {
	return func(k string) string { return pairs[k] }
}

func TestUserAgent(t *testing.T) {
	platform := runtime.GOOS + "-" + runtime.GOARCH
	base := "terraform-provider-authproxy/0.2.0 terraform/1.14.3"
	cases := []struct {
		name string
		env  map[string]string
		want string
	}{
		{"platform only", nil, base + " (" + platform + ")"},
		{"CI", map[string]string{"CI": "true"}, base + " (" + platform + "; ci)"},
		{"TF_IN_AUTOMATION", map[string]string{"TF_IN_AUTOMATION": "1"}, base + " (" + platform + "; ci)"},
		{"agent", map[string]string{"CLAUDECODE": "1"}, base + " (" + platform + "; agent)"},
		{"ci then agent", map[string]string{"CI": "1", "GEMINI_CLI": "1", "AI_AGENT": "1"}, base + " (" + platform + "; ci; agent)"},
		{"empty, 0 and false don't count", map[string]string{"CI": "0", "TF_IN_AUTOMATION": "", "AI_AGENT": "FALSE"}, base + " (" + platform + ")"},
		{"CURSOR_TRACE_ID alone is not an agent", map[string]string{"CURSOR_TRACE_ID": "abc"}, base + " (" + platform + ")"},
		{"DO_NOT_TRACK drops the comment", map[string]string{"DO_NOT_TRACK": "1", "CI": "1", "CLAUDECODE": "1"}, base},
		{"DO_NOT_TRACK=0 keeps it", map[string]string{"DO_NOT_TRACK": "0"}, base + " (" + platform + ")"},
		{"DO_NOT_TRACK=false keeps it", map[string]string{"DO_NOT_TRACK": "false"}, base + " (" + platform + ")"},
		{"TF_APPEND_USER_AGENT appended", map[string]string{"TF_APPEND_USER_AGENT": " acme-pipeline/3 "}, base + " (" + platform + ") acme-pipeline/3"},
		{"TF_APPEND_USER_AGENT kept under DO_NOT_TRACK", map[string]string{"TF_APPEND_USER_AGENT": "acme/3", "DO_NOT_TRACK": "1"}, base + " acme/3"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := userAgent("0.2.0", "1.14.3", envOf(c.env)); got != c.want {
				t.Fatalf("got %q, want %q", got, c.want)
			}
		})
	}
}

func TestUserAgentEveryAgentVariable(t *testing.T) {
	for _, name := range agentEnvVars {
		if got := userAgent("1", "1", envOf(map[string]string{name: "1"})); !strings.HasSuffix(got, "; agent)") {
			t.Errorf("%s: %q", name, got)
		}
	}
}

func TestUserAgentWithoutTerraformVersion(t *testing.T) {
	got := userAgent("0.2.0", "", envOf(map[string]string{"DO_NOT_TRACK": "1"}))
	if got != "terraform-provider-authproxy/0.2.0" {
		t.Fatalf("got %q", got)
	}
}

// The list is documented: the README and the provider page name every variable, and nothing drops out unnoticed.
func TestAgentEnvVarsAreDocumented(t *testing.T) {
	want := []string{"AI_AGENT", "CLAUDECODE", "CLAUDE_CODE", "CURSOR_AGENT", "CODEX_SANDBOX", "GEMINI_CLI", "AUGMENT_AGENT", "OPENCODE_CLIENT"}
	if strings.Join(agentEnvVars, ",") != strings.Join(want, ",") {
		t.Fatalf("agentEnvVars = %v: update this test, the README and templates/index.md.tmpl together", agentEnvVars)
	}
	for _, file := range []string{"../../README.md", "../../templates/index.md.tmpl"} {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range want {
			if !strings.Contains(string(raw), "`"+name+"`") {
				t.Errorf("%s doesn't name %s", file, name)
			}
		}
	}
}
