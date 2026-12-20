package provider

import (
	"runtime"
	"strings"
)

// agentEnvVars: the environment variables AI coding agents set for the commands they run. Any of them set (to anything
// but empty, "0" or "false") adds "agent" to the User-Agent comment. The list matches the AuthProxy CLI's. Cursor's
// CURSOR_TRACE_ID is left out on purpose: Cursor sets it in its integrated terminal for people too.
var agentEnvVars = []string{
	"AI_AGENT",        // the generic one, set by several agents
	"CLAUDECODE",      // Claude Code
	"CLAUDE_CODE",     // Claude Code (older name)
	"CURSOR_AGENT",    // Cursor's agent / cursor-agent CLI
	"CODEX_SANDBOX",   // OpenAI Codex CLI
	"GEMINI_CLI",      // Gemini CLI
	"AUGMENT_AGENT",   // Augment
	"OPENCODE_CLIENT", // opencode
}

// envSet: the variable holds anything but empty, "0" or "false" (any case).
func envSet(getenv func(string) string, name string) bool {
	v := strings.ToLower(strings.TrimSpace(getenv(name)))
	return v != "" && v != "0" && v != "false"
}

// userAgent builds the User-Agent the provider sends to AuthProxy (README, "What the provider sends"):
//
//	terraform-provider-authproxy/<v> terraform/<tfv> (<os>-<arch>[; ci][; agent]) [TF_APPEND_USER_AGENT]
//
// ci comes from CI or TF_IN_AUTOMATION; agent from agentEnvVars. DO_NOT_TRACK drops the comment (name and versions
// stay: AuthProxy's firewall refuses a bare User-Agent). TF_APPEND_USER_AGENT, Terraform's own convention for a
// user-chosen suffix, is appended as is, whatever DO_NOT_TRACK says: the user wrote it.
func userAgent(version, terraformVersion string, getenv func(string) string) string {
	ua := "terraform-provider-authproxy/" + version
	if terraformVersion != "" {
		ua += " terraform/" + terraformVersion
	}
	if !envSet(getenv, "DO_NOT_TRACK") {
		comment := runtime.GOOS + "-" + runtime.GOARCH
		if envSet(getenv, "CI") || envSet(getenv, "TF_IN_AUTOMATION") {
			comment += "; ci"
		}
		for _, name := range agentEnvVars {
			if envSet(getenv, name) {
				comment += "; agent"
				break
			}
		}
		ua += " (" + comment + ")"
	}
	if extra := strings.TrimSpace(getenv("TF_APPEND_USER_AGENT")); extra != "" {
		ua += " " + extra
	}
	return ua
}
