package provider

import (
	"net/http"
	"slices"
	"strings"
)

// fakeRoutes: the registry operation behind each route the fake answers (method, OpenAPI path, operationId). The fake
// refuses (500) a call to an operation missing from required-operations.json, or to a route not in this table, so the
// provider's own CI catches a call the configure-time check wouldn't cover. orgs_list and
// workload_identity_presets_list are listed ahead of the data sources that call them.
var fakeRoutes = []struct{ method, path, op string }{
	{"POST", "/api/{org}/access-policies", "access_policies_create"},
	{"DELETE", "/api/{org}/access-policies/{policy}", "access_policies_delete"},
	{"GET", "/api/{org}/access-policies/{policy}", "access_policies_get"},
	{"GET", "/api/{org}/access-policies", "access_policies_list"},
	{"PATCH", "/api/{org}/access-policies/{policy}", "access_policies_update"},
	{"POST", "/api/{org}/identity-providers", "identity_providers_create"},
	{"DELETE", "/api/{org}/identity-providers/{idp}", "identity_providers_delete"},
	{"GET", "/api/{org}/identity-providers/{idp}", "identity_providers_get"},
	{"GET", "/api/{org}/identity-providers", "identity_providers_list"},
	{"PATCH", "/api/{org}/identity-providers/{idp}", "identity_providers_update"},
	{"GET", "/api/_manifest", "manifest_get"},
	{"POST", "/api/{org}/mcp-servers", "mcp_servers_create"},
	{"DELETE", "/api/{org}/mcp-servers/{server}", "mcp_servers_delete"},
	{"GET", "/api/{org}/mcp-servers/{server}", "mcp_servers_get"},
	{"GET", "/api/{org}/mcp-servers", "mcp_servers_list"},
	{"PATCH", "/api/{org}/mcp-servers/{server}", "mcp_servers_update"},
	{"POST", "/api/{org}/rate-limit-policies", "rate_limit_policies_create"},
	{"DELETE", "/api/{org}/rate-limit-policies/{policy}", "rate_limit_policies_delete"},
	{"GET", "/api/{org}/rate-limit-policies/{policy}", "rate_limit_policies_get"},
	{"GET", "/api/{org}/rate-limit-policies", "rate_limit_policies_list"},
	{"PATCH", "/api/{org}/rate-limit-policies/{policy}", "rate_limit_policies_update"},
	{"POST", "/api/{org}/registered-clients", "registered_clients_create"},
	{"DELETE", "/api/{org}/registered-clients/{client}", "registered_clients_delete"},
	{"GET", "/api/{org}/registered-clients/{client}", "registered_clients_get"},
	{"GET", "/api/{org}/registered-clients", "registered_clients_list"},
	{"PATCH", "/api/{org}/registered-clients/{client}", "registered_clients_update"},
	{"POST", "/api/{org}/service-accounts", "service_accounts_create"},
	{"DELETE", "/api/{org}/service-accounts/{sa}", "service_accounts_delete"},
	{"GET", "/api/{org}/service-accounts/{sa}", "service_accounts_get"},
	{"GET", "/api/{org}/service-accounts", "service_accounts_list"},
	{"PATCH", "/api/{org}/service-accounts/{sa}", "service_accounts_update"},
	{"POST", "/api/{org}/sites/{slug}/access-policies/attach", "sites_attach_access_policy"},
	{"POST", "/api/{org}/sites/{slug}/identity-providers/attach", "sites_attach_identity_provider"},
	{"POST", "/api/{org}/sites/{slug}/mcp-servers/attach", "sites_attach_mcp_server"},
	{"POST", "/api/{org}/sites/{slug}/rate-limit-policies/attach", "sites_attach_rate_limit_policy"},
	{"POST", "/api/{org}/sites/{slug}/registered-clients/attach", "sites_attach_registered_client"},
	{"POST", "/api/{org}/sites/{slug}/service-accounts/attach", "sites_attach_service_account"},
	{"POST", "/api/{org}/sites/{slug}/rate-limit-policies/tools/attach", "sites_attach_tool_rate_limit_policy"},
	{"POST", "/api/{org}/sites", "sites_create"},
	{"DELETE", "/api/{org}/sites/{slug}", "sites_delete"},
	{"POST", "/api/{org}/sites/{slug}/access-policies/detach", "sites_detach_access_policy"},
	{"POST", "/api/{org}/sites/{slug}/identity-providers/detach", "sites_detach_identity_provider"},
	{"POST", "/api/{org}/sites/{slug}/mcp-servers/detach", "sites_detach_mcp_server"},
	{"POST", "/api/{org}/sites/{slug}/rate-limit-policies/detach", "sites_detach_rate_limit_policy"},
	{"POST", "/api/{org}/sites/{slug}/registered-clients/detach", "sites_detach_registered_client"},
	{"POST", "/api/{org}/sites/{slug}/service-accounts/detach", "sites_detach_service_account"},
	{"POST", "/api/{org}/sites/{slug}/rate-limit-policies/tools/detach", "sites_detach_tool_rate_limit_policy"},
	{"GET", "/api/{org}/sites/{slug}", "sites_get"},
	{"POST", "/api/{org}/sites/{slug}/enabled", "sites_set_enabled"},
	{"PATCH", "/api/{org}/sites/{slug}/access-requests", "sites_update_access_requests"},
	{"PATCH", "/api/{org}/sites/{slug}/app", "sites_update_app"},
	{"PATCH", "/api/{org}/sites/{slug}/app-address", "sites_update_app_address"},
	{"PATCH", "/api/{org}/sites/{slug}/identity-assertion", "sites_update_identity_assertion"},
	{"PATCH", "/api/{org}/sites/{slug}/mcp-servers/tool-guard", "sites_update_mcp_tool_guard"},
	{"PATCH", "/api/{org}/sites/{slug}/mcp-servers/events", "sites_update_mcp_events"},
	{"PATCH", "/api/{org}/sites/{slug}/backend", "sites_update_backend"},
	{"PATCH", "/api/{org}/sites/{slug}/backend-auth", "sites_update_backend_auth"},
	{"PATCH", "/api/{org}/sites/{slug}/client-registration", "sites_update_client_registration"},
	{"PATCH", "/api/{org}/sites/{slug}/code-mode", "sites_update_code_mode"},
	{"PATCH", "/api/{org}/sites/{slug}/id-jag", "sites_update_id_jag"},
	{"PATCH", "/api/{org}/sites/{slug}/mcp-apps", "sites_update_mcp_apps"},
	{"PATCH", "/api/{org}/sites/{slug}/mcp-servers/tool-rules", "sites_update_mcp_tool_rules"},
	{"PATCH", "/api/{org}/sites/{slug}/path-rules", "sites_update_path_rules"},
	{"PATCH", "/api/{org}/sites/{slug}/session", "sites_update_session"},
	{"PATCH", "/api/{org}/sites/{slug}/tunnel", "sites_update_tunnel"},
	{"PATCH", "/api/{org}/sites/{slug}/type", "sites_update_type"},
	{"GET", "/api/{org}/sites/{slug}/branding", "sites_get_branding"},
	{"PATCH", "/api/{org}/sites/{slug}/branding", "sites_update_branding"},
	{"GET", "/api/{org}/sites/{slug}/sign-in-page", "sites_get_sign_in_page"},
	{"PATCH", "/api/{org}/sites/{slug}/sign-in-page", "sites_update_sign_in_page"},
	{"GET", "/api/{org}/sites/{slug}/event-webhooks", "sites_list_event_webhooks"},
	{"PATCH", "/api/{org}/sites/{slug}/event-webhooks", "sites_update_event_webhooks"},
	{"GET", "/api/{org}/sites/{slug}/mcp-servers/guardrails", "sites_get_mcp_guardrails"},
	{"PATCH", "/api/{org}/sites/{slug}/mcp-servers/guardrails", "sites_update_mcp_guardrails"},
	{"GET", "/api/{org}/sites/{slug}/custom-domain", "sites_custom_domain_get"},
	{"POST", "/api/{org}/sites/{slug}/custom-domain", "sites_custom_domain_add"},
	{"DELETE", "/api/{org}/sites/{slug}/custom-domain", "sites_custom_domain_remove"},
	{"POST", "/api/{org}/sites/{slug}/custom-domain/check", "sites_custom_domain_check"},
	{"POST", "/api/{org}/sites/{slug}/custom-domain/primary", "sites_custom_domain_set_primary"},
	{"GET", "/api/{org}/export-destinations", "export_destinations_list"},
	{"GET", "/api/{org}/export-destinations/{destination}", "export_destinations_get"},
	{"POST", "/api/{org}/export-destinations", "export_destinations_create"},
	{"PATCH", "/api/{org}/export-destinations/{destination}", "export_destinations_update"},
	{"DELETE", "/api/{org}/export-destinations/{destination}", "export_destinations_delete"},
	{"GET", "/api/{org}/connection-providers", "connection_providers_list"},
	{"GET", "/api/{org}/connection-providers/{provider}", "connection_providers_get"},
	{"POST", "/api/{org}/connection-providers", "connection_providers_create"},
	{"PATCH", "/api/{org}/connection-providers/{provider}", "connection_providers_update"},
	{"DELETE", "/api/{org}/connection-providers/{provider}", "connection_providers_delete"},
	{"GET", "/api/{org}/connection-provider-templates", "connection_provider_templates_list"},
	{"POST", "/api/{org}/service-accounts/{sa}/federated-identities", "service_accounts_add_federated_identity"},
	{"POST", "/api/{org}/service-accounts/{sa}/federated-identities/toggle", "service_accounts_toggle_federated_identity"},
	{"POST", "/api/{org}/service-accounts/{sa}/federated-identities/revoke", "service_accounts_revoke_federated_identity"},
	{"GET", "/api/orgs", "orgs_list"},
	{"GET", "/api/{org}/workload-identity-presets", "workload_identity_presets_list"},
}

// fakeOperation: the operationId of a call, or "" when no route matches (the most literal template wins).
func fakeOperation(method, path string) string {
	segs := strings.Split(path, "/")
	best, bestLiterals := "", -1
	for _, r := range fakeRoutes {
		t := strings.Split(r.path, "/")
		if r.method != method || len(t) != len(segs) {
			continue
		}
		literals, ok := 0, true
		for i := range t {
			if strings.HasPrefix(t[i], "{") {
				continue
			}
			if t[i] != segs[i] {
				ok = false
				break
			}
			literals++
		}
		if ok && literals > bestLiterals {
			best, bestLiterals = r.op, literals
		}
	}
	return best
}

// unlistedOperation answers 500 when the call isn't a listed operation (see fakeRoutes); true when it did.
func unlistedOperation(w http.ResponseWriter, r *http.Request) bool {
	op := fakeOperation(r.Method, r.URL.Path)
	if op != "" && slices.Contains(requiredOperations(), op) {
		return false
	}
	w.WriteHeader(http.StatusInternalServerError)
	if op == "" {
		_, _ = w.Write([]byte(`{"message":"fake: no route for ` + r.Method + ` ` + r.URL.Path + `","code":"fake_unknown_route"}`))
	} else {
		_, _ = w.Write([]byte(`{"message":"fake: ` + op + ` is not in required-operations.json","code":"fake_unlisted_operation"}`))
	}
	return true
}
