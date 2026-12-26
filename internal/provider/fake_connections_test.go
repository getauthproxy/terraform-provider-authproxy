package provider

// The fake API's workload identities of a service account, export destinations and connection providers, as the dashboard
// answers them for what the provider uses.

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// connections answers their routes; false for another one.
func (f *fakeAPI) connections(w http.ResponseWriter, r *http.Request, parts []string, body map[string]any) bool {
	reply := func(status int, v any) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	refuse := func(status int, code, msg string) { reply(status, map[string]any{"message": msg, "code": code}) }
	switch {
	case parts[2] == "service-accounts" && len(parts) >= 5:
		f.workloadIdentities(parts, body, reply, refuse)
	case parts[2] == "connection-provider-templates":
		reply(200, map[string]any{"enabled": true, "templates": []any{
			map[string]any{"id": "github", "allowedHosts": fakePinned["github"]}, map[string]any{"id": "microsoft", "allowedHosts": fakePinned["microsoft"]}}})
	case parts[2] == "export-destinations":
		f.entity(r, parts, body, "exportDestinations", "exportDestination", f.destinations, fakeDestination, reply, refuse)
	case parts[2] == "connection-providers":
		f.entity(r, parts, body, "connectionProviders", "connectionProvider", f.connProviders, f.fakeConnectionProvider, reply, refuse)
	default:
		return false
	}
	return true
}

func (f *fakeAPI) workloadIdentities(parts []string, body map[string]any, reply func(int, any), refuse func(int, string, string)) {
	account, ok := f.accounts[parts[3]]
	if !ok {
		refuse(404, "not_found", "Service account not found")
		return
	}
	if parts[4] == "tokens" {
		f.serviceTokens(account, parts, body, reply)
		return
	}
	list := account["federatedCredentials"].([]any)
	if len(parts) == 5 {
		str := func(k string) string { s, _ := body[k].(string); return strings.TrimSpace(s) }
		f.seq++
		v := map[string]any{"id": fmt.Sprintf("wi-%d", f.seq), "name": body["name"], "scopes": body["scopes"], "enabled": true, "issuer": str("issuer"),
			"audience": str("audience"), "subjectPattern": nil, "claimMatch": nil, "claimRules": nil, "preset": nil}
		claims := map[string]string{}
		if str("preset") != "" {
			if str("preset") != "github-actions" {
				refuse(400, "invalid_federated_identity", "preset: Unknown preset")
				return
			}
			fields := body["fields"].(map[string]any)
			if fields["repositoryOwnerId"] == nil {
				refuse(400, "invalid_federated_identity", "repositoryOwnerId: Owner id is required")
				return
			}
			if fields["repositoryId"] == nil && body["acknowledgeTenantWide"] != true {
				refuse(400, "invalid_federated_identity", "acknowledge.tenantWide: With no repository id, every repository of this owner can get a token. Add the repository id, or confirm \"every repository of this owner\".")
				return
			}
			for k, x := range fields {
				claims[map[string]string{"repositoryOwnerId": "repository_owner_id", "repositoryId": "repository_id", "environment": "environment"}[k]] = x.(string)
			}
			v["issuer"] = "https://token.actions.githubusercontent.com"
			if str("audience") == "" {
				v["audience"] = "authproxy:" + account["id"].(string)
			}
			v["preset"] = map[string]any{"id": "github-actions", "label": "GitHub Actions", "issuer": "github", "params": map[string]any{}, "fields": fields}
		} else {
			if s := str("subjectPattern"); s != "" {
				v["subjectPattern"] = s
			}
			for _, line := range strings.Split(str("claimMatch"), "\n") {
				if k, x, ok := strings.Cut(line, "="); ok {
					claims[k] = x
				}
			}
		}
		if len(claims) > 0 {
			raw, _ := json.Marshal(claims)
			v["claimMatch"] = string(raw)
		}
		account["federatedCredentials"] = append(list, v)
		reply(200, map[string]any{"success": true, "identity": map[string]any{"id": v["id"]}, "warnings": []any{}})
		return
	}
	for i, x := range list {
		v := x.(map[string]any)
		if v["id"] != body["id"] {
			continue
		}
		if parts[5] == "revoke" {
			account["federatedCredentials"] = slices.Delete(slices.Clone(list), i, i+1)
		} else {
			v["enabled"] = body["enabled"]
		}
		reply(200, map[string]any{"success": true})
		return
	}
	refuse(404, "not_found", "Federated identity not found")
}

func (f *fakeAPI) serviceTokens(account map[string]any, parts []string, body map[string]any, reply func(int, any)) {
	list := account["tokens"].([]any)
	if len(parts) == 6 {
		account["tokens"] = slices.DeleteFunc(slices.Clone(list), func(t any) bool { return t.(map[string]any)["id"] == body["tokenId"] })
		reply(200, map[string]any{"success": true})
		return
	}
	f.seq++
	id, end := fmt.Sprintf("tok-%d", f.seq), any(nil)
	if d, ok := body["expiresInDays"].(float64); ok {
		end = time.Now().UTC().Add(time.Duration(d) * 24 * time.Hour).Format("2006-01-02T15:04:05.000Z")
	}
	account["tokens"] = append(list, map[string]any{"id": id, "name": body["name"], "scopes": "mcp:use", "createdAt": time.Now().UTC().Format(time.RFC3339), "lastUsedAt": nil, "expiresAt": end})
	reply(200, map[string]any{"revealedCredential": "ap_st_value_of_" + id, "tokenId": id, "expiresAt": end})
}

// entity: list, get, create, update and delete of an organization entity; build makes the next view, or says why not.
func (f *fakeAPI) entity(r *http.Request, parts []string, body map[string]any, many, one string, all map[string]map[string]any,
	build func(view, body map[string]any) (map[string]any, int, string, string), reply func(int, any), refuse func(int, string, string)) {
	if len(parts) == 3 && r.Method == http.MethodGet {
		reply(200, map[string]any{many: slices.Collect(maps.Values(all))})
		return
	}
	var slug string
	var held map[string]any
	if len(parts) == 4 {
		slug, held = parts[3], all[parts[3]]
		if held == nil {
			refuse(404, "not_found", "Not found")
			return
		}
	}
	switch r.Method {
	case http.MethodGet:
		reply(200, map[string]any{one: held})
	case http.MethodDelete:
		switch {
		case r.URL.Query().Get("confirm") != slug:
			refuse(400, "confirmation_mismatch", "confirm doesn't name the target")
		case f.inUse[slug]:
			refuse(409, "in_use", "It is used by wiki")
		default:
			delete(all, slug)
			reply(200, map[string]any{"success": true})
		}
	default:
		view, status, code, msg := build(held, body)
		if status != 0 {
			refuse(status, code, msg)
			return
		}
		if held == nil {
			slug, _ = body["slug"].(string)
			if slug == "" {
				slug = strings.ToLower(strings.ReplaceAll(body["name"].(string), " ", "-"))
			}
			if all[slug] != nil {
				refuse(409, "slug_taken", "taken")
				return
			}
			view["slug"] = slug
		}
		all[slug] = view
		reply(200, map[string]any{"success": true, one: view, "revealedCredential": "whsec_revealed"})
	}
}

func fakeDestination(held, body map[string]any) (map[string]any, int, string, string) {
	bad := func(msg string) (map[string]any, int, string, string) {
		return nil, 422, "invalid_export_destination", msg
	}
	v := map[string]any{"datasets": []any{}, "sites": nil, "tunnels": nil, "authHeaderName": nil, "type": "webhook", "encoding": nil, "protocol": nil,
		"headerNames": []any{}, "gzip": false, "status": "active"}
	if held != nil {
		v = maps.Clone(held)
	}
	for _, k := range []string{"name", "datasets", "sites", "tunnels", "gzip", "status", "type"} {
		if x, ok := body[k]; ok {
			v[k] = x
		}
	}
	if u, ok := body["url"].(string); ok {
		p, _ := url.Parse(u)
		if held != nil && held["host"] != p.Hostname() {
			_, a := body["authHeader"]
			_, h := body["headers"]
			if (held["authHeaderName"] != nil && !a) || (len(held["headerNames"].([]any)) > 0 && !h) {
				return bad("headers: The destination host changed: re-enter the auth headers for the new host, or remove them.")
			}
		}
		v["host"] = p.Hostname()
	}
	if a, sent := body["authHeader"]; sent {
		if v["type"] != "webhook" {
			return bad("authHeader: an OTLP destination takes its auth in headers (up to 3)")
		}
		v["authHeaderName"] = nil
		if m, ok := a.(map[string]any); ok {
			v["authHeaderName"] = m["name"]
		}
	}
	if h, sent := body["headers"]; sent {
		if v["type"] != "otlp" {
			return bad("headers: a webhook destination takes one authHeader")
		}
		names := []any{}
		list, _ := h.([]any)
		for _, x := range list {
			names = append(names, x.(map[string]any)["name"])
		}
		v["headerNames"] = names
	}
	if c, ok := body["sinkConfig"].(map[string]any); ok {
		if v["type"] != "otlp" {
			return bad("sinkConfig: a webhook destination takes none")
		}
		v["protocol"], v["encoding"] = c["protocol"], c["encoding"]
	}
	return v, 0, "", ""
}

var fakePinned = map[string][]any{"github": {"api.github.com", "api.githubcopilot.com"}, "microsoft": {"graph.microsoft.com"}}

func (f *fakeAPI) fakeConnectionProvider(held, body map[string]any) (map[string]any, int, string, string) {
	view, cfg := map[string]any{"description": nil, "enabled": true, "secretConfigured": false, "template": body["template"]}, map[string]any{"clientId": "", "issuer": nil,
		"revocation": map[string]any{"style": "none"}, "clientAuth": "client_secret_basic", "scopes": []any{}, "extraAuthorizeParams": map[string]any{}, "account": nil, "tenant": nil,
		"registration": nil}
	if held != nil {
		view, cfg = maps.Clone(held), maps.Clone(held["config"].(map[string]any))
	} else {
		f.seq++
		id := fmt.Sprintf("cp_%d", f.seq)
		view["id"], view["redirectUri"] = id, "https://authproxy.example/_auth/connect/callback/"+id
	}
	before := maps.Clone(cfg)
	template, _ := view["template"].(string)
	for _, k := range []string{"name", "enabled"} {
		if x, ok := body[k]; ok {
			view[k] = x
		}
	}
	if d, ok := body["description"]; ok {
		view["description"] = d
		if d == "" {
			view["description"] = nil
		}
	}
	for _, k := range []string{"authorizationEndpoint", "tokenEndpoint", "revocation", "issuer", "clientAuth", "extraAuthorizeParams", "account"} {
		x, sent := body[k]
		if sent && template != "" {
			return nil, 422, "connection_provider_invalid", "The template pins " + k
		}
		if sent {
			cfg[k] = x
		}
	}
	for _, k := range []string{"clientId", "scopes", "tenant"} {
		if x, ok := body[k]; ok {
			cfg[k] = x
		}
	}
	if template != "" && held == nil {
		cfg["authorizationEndpoint"], cfg["tokenEndpoint"], cfg["clientAuth"] = "https://"+template+".example/authorize", "https://"+template+".example/token", "client_secret_post"
		if body["scopes"] == nil {
			cfg["scopes"] = []any{"repo", "read:user"}
		}
	}
	if hosts, ok := body["allowedHosts"].([]any); ok || held == nil {
		all := slices.Clone(fakePinned[template])
		for _, h := range hosts {
			if !slices.Contains(all, h) {
				all = append(all, h)
			}
		}
		cfg["allowedHosts"] = all
	}
	differs := func(keys ...string) bool {
		for _, k := range keys {
			a, _ := json.Marshal(before[k])
			b, _ := json.Marshal(cfg[k])
			if string(a) != string(b) {
				return true
			}
		}
		return false
	}
	if held != nil {
		slug, _ := held["slug"].(string)
		if f.connected[slug] && differs("clientId", "scopes", "tenant", "authorizationEndpoint", "tokenEndpoint", "revocation", "issuer") {
			if body["confirmInvalidate"] != true {
				return nil, 409, "invalidate_requires_confirmation", "2 people are connected through it"
			}
			delete(f.connected, slug)
		}
		if differs("tenant", "authorizationEndpoint", "tokenEndpoint", "revocation", "issuer") {
			view["secretConfigured"] = false
		}
	}
	if body["clientSecret"] != nil {
		view["secretConfigured"] = true
	}
	view["config"] = cfg
	return view, 0, "", ""
}
