package provider

// The fake API's registered_clients_* (registered-clients.ts): redirect URIs trimmed and de-duplicated, grants in a
// stable order, the coherence rules, the type immutable, omitted keeps.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

var grantOrder = []string{grantAuthorizationCode, grantRefreshToken, grantDeviceCode, grantJWTBearer}

func fakeCleanClient(view map[string]any, body map[string]any) string {
	if v, ok := body["redirectUris"].([]any); ok {
		out := []any{}
		seen := map[string]bool{}
		for _, x := range v {
			u := strings.TrimSpace(x.(string))
			if u == "" || seen[u] {
				continue
			}
			seen[u] = true
			out = append(out, u)
		}
		view["redirectUris"] = out
	}
	if v, ok := body["grantTypes"].([]any); ok {
		has := map[string]bool{}
		for _, g := range v {
			has[g.(string)] = true
		}
		out := []any{}
		for _, g := range grantOrder {
			if has[g] {
				out = append(out, g)
			}
		}
		view["grantTypes"] = out
	}
	has := map[string]bool{}
	for _, g := range view["grantTypes"].([]any) {
		has[g.(string)] = true
	}
	switch {
	case !has[grantAuthorizationCode] && !has[grantDeviceCode] && !has[grantJWTBearer]:
		return "grantTypes: Allow the authorization code grant, the device code grant, or the jwt-bearer grant."
	case has[grantJWTBearer] && view["clientType"] != "confidential":
		return "grantTypes: The jwt-bearer grant (ID-JAG) needs a confidential client."
	case has[grantAuthorizationCode] && len(view["redirectUris"].([]any)) == 0:
		return "redirectUris: The authorization code grant needs at least one redirect URI."
	}
	return ""
}

func (f *fakeAPI) registeredClients(w http.ResponseWriter, r *http.Request, parts []string, body map[string]any) {
	reply := func(status int, v any) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	switch {
	case len(parts) == 3 && r.Method == http.MethodGet:
		list := []any{}
		for _, v := range f.clients {
			list = append(list, v)
		}
		reply(200, map[string]any{"registeredClients": list})
	case len(parts) == 3 && r.Method == http.MethodPost:
		slug, _ := body["slug"].(string)
		if slug == "" {
			slug = strings.ToLower(strings.ReplaceAll(body["name"].(string), " ", "-"))
		}
		var desc any
		if d, _ := body["description"].(string); d != "" {
			desc = d
		}
		f.seq++
		// A new client_id per create, as the server mints one (a replaced client has another).
		view := map[string]any{"clientId": fmt.Sprintf("ap_pc_%s%d", slug, f.seq), "slug": slug, "name": body["name"], "description": desc,
			"clientType": body["clientType"], "redirectUris": []any{}, "grantTypes": []any{grantAuthorizationCode, grantRefreshToken},
			"hasSecret": body["clientType"] == "confidential", "attachedSites": []any{}}
		if msg := fakeCleanClient(view, body); msg != "" {
			reply(422, map[string]any{"message": msg, "code": "invalid_registered_client"})
			return
		}
		f.clients[slug] = view
		out := map[string]any{"success": true, "registeredClient": view}
		if view["hasSecret"] == true {
			out["revealedCredential"] = "ap_pcs_secret"
		}
		reply(200, out)
	case len(parts) == 4:
		view, ok := f.clients[parts[3]]
		if !ok {
			reply(404, map[string]any{"message": "Registered client not found", "code": "not_found"})
			return
		}
		switch r.Method {
		case http.MethodGet:
			reply(200, map[string]any{"registeredClient": view})
		case http.MethodPatch:
			next := map[string]any{}
			for k, v := range view {
				next[k] = v
			}
			if n, ok := body["name"]; ok {
				next["name"] = n
			}
			if d, ok := body["description"]; ok {
				if d == "" {
					d = nil
				}
				next["description"] = d
			}
			if msg := fakeCleanClient(next, body); msg != "" {
				reply(422, map[string]any{"message": msg, "code": "invalid_registered_client"})
				return
			}
			f.clients[parts[3]] = next
			reply(200, map[string]any{"success": true, "registeredClient": next, "affectedSites": []any{}})
		case http.MethodDelete:
			if r.URL.Query().Get("confirm") != parts[3] {
				reply(400, map[string]any{"message": "confirm doesn't name the target", "code": "confirmation_mismatch"})
				return
			}
			if f.inUse[parts[3]] {
				reply(409, map[string]any{"message": "Still attached to 1 site (blog): detach it first", "code": "in_use"})
				return
			}
			delete(f.clients, parts[3])
			reply(200, map[string]any{"success": true})
		}
	}
}
