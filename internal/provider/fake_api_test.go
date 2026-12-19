package provider

// The in-process fake AuthProxy API the end-to-end tests use when no real dashboard is given
// (AUTHPROXY_CONTRACT_URL unset). It mirrors the dashboard for what the provider uses; the contract test
// (`make test-terraform-provider` in the monorepo) runs the same tests against the real dashboard.

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
)

type fakeAPI struct {
	mu       sync.Mutex
	org      string
	accounts map[string]map[string]any // slug → view
	idps     map[string]map[string]any // slug → view
	policies map[string]map[string]any // slug → view
	// inUse: deletes of these slugs answer 409 in_use (still attached to a site).
	inUse map[string]bool
}

func newFakeAPI(org string) *fakeAPI {
	return &fakeAPI{org: org, accounts: map[string]map[string]any{}, idps: map[string]map[string]any{}, policies: map[string]map[string]any{}, inUse: map[string]bool{}}
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	raw, _ := io.ReadAll(r.Body)
	var body map[string]any
	_ = json.Unmarshal(raw, &body)
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) >= 3 && parts[0] == "api" && parts[1] == f.org && parts[2] == "access-policies" {
		f.accessPolicies(w, r, parts, body)
		return
	}
	if len(parts) >= 3 && parts[0] == "api" && parts[1] == f.org && parts[2] == "identity-providers" {
		f.identityProviders(w, r, parts, body)
		return
	}
	if len(parts) < 3 || parts[0] != "api" || parts[1] != f.org || parts[2] != "service-accounts" {
		w.WriteHeader(404)
		_, _ = io.WriteString(w, `{"message":"Organization not found","code":"not_found"}`)
		return
	}
	reply := func(status int, v any) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	switch {
	case len(parts) == 3 && r.Method == http.MethodGet:
		list := []any{}
		for _, v := range f.accounts {
			list = append(list, v)
		}
		reply(200, map[string]any{"serviceAccounts": list})
	case len(parts) == 3 && r.Method == http.MethodPost:
		slug, _ := body["slug"].(string)
		if slug == "" {
			slug = strings.ToLower(strings.ReplaceAll(body["name"].(string), " ", "-"))
		}
		view := map[string]any{"id": "sa_" + slug, "slug": slug, "name": body["name"], "description": nil,
			"scopes": body["scopes"], "rateLimitPolicy": nil, "tokens": []any{}}
		if d, ok := body["description"].(string); ok && d != "" {
			view["description"] = d
		}
		f.accounts[slug] = view
		reply(200, map[string]any{"success": true, "serviceAccount": view})
	case len(parts) == 4:
		view, ok := f.accounts[parts[3]]
		if !ok {
			reply(404, map[string]any{"message": "Service account not found", "code": "not_found"})
			return
		}
		switch r.Method {
		case http.MethodGet:
			reply(200, map[string]any{"serviceAccount": view})
		case http.MethodPatch:
			for k, v := range body {
				switch k {
				case "description":
					if v == "" {
						v = nil
					}
					view[k] = v
				case "rateLimitPolicy":
					if v == nil {
						view[k] = nil
					} else {
						view[k] = map[string]any{"slug": v, "name": v}
					}
				default:
					view[k] = v
				}
			}
			reply(200, map[string]any{"success": true, "serviceAccount": view})
		case http.MethodDelete:
			if r.URL.Query().Get("confirm") != parts[3] {
				reply(400, map[string]any{"message": "confirm doesn't name the target", "code": "confirmation_mismatch"})
				return
			}
			delete(f.accounts, parts[3])
			reply(200, map[string]any{"success": true})
		}
	}
}

// identityProviders behaves like the dashboard's identity_providers_* for the fields the provider manages.
func (f *fakeAPI) identityProviders(w http.ResponseWriter, r *http.Request, parts []string, body map[string]any) {
	reply := func(status int, v any) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	str := func(v any, dflt string) string {
		if s, ok := v.(string); ok && s != "" {
			return s
		}
		return dflt
	}
	switch {
	case len(parts) == 3 && r.Method == http.MethodGet:
		reply(200, map[string]any{"identityProviders": []any{}})
	case len(parts) == 3 && r.Method == http.MethodPost:
		if d, ok := body["displayName"].(string); ok && utf16Len(d) > 60 {
			reply(400, map[string]any{"message": "displayName: String must contain at most 60 character(s)", "code": "validation_error"})
			return
		}
		slug := str(body["slug"], strings.ToLower(strings.ReplaceAll(body["name"].(string), " ", "-")))
		groups := []any{"groups"}
		if g, ok := body["groupsClaim"].([]any); ok && len(g) > 0 {
			groups = g
		}
		oidc := map[string]any{
			"issuer": strings.TrimRight(body["issuer"].(string), "/"), "clientId": body["clientId"], "scopes": str(body["scopes"], "openid email profile"),
			"displayName": str(body["displayName"], body["name"].(string)), "emailClaim": str(body["emailClaim"], "email"),
			"nameClaim": str(body["nameClaim"], "name"), "subClaim": str(body["subClaim"], "sub"),
			"assumeEmailVerified": body["assumeEmailVerified"] == true, "groupsClaim": groups,
			"useUserinfo": body["useUserinfo"] == true, "redirect": "per_idp", "backchannelLogout": false, "rpLogout": false,
			"idJag": false, "idJagAssumeEmailVerified": false,
		}
		var desc any
		if d := str(body["description"], ""); d != "" {
			desc = d
		}
		view := map[string]any{"id": "idp_" + slug, "slug": slug, "name": body["name"], "description": desc, "kind": "oidc",
			"builtIn": false, "oidc": oidc, "secretConfigured": true,
			"redirectUri":           "https://authproxy.app/_auth/callback/oidc/idp_" + slug,
			"backchannelLogoutUri":  "https://authproxy.app/_auth/backchannel-logout/idp_" + slug,
			"postLogoutRedirectUri": "https://authproxy.app/_auth/logged-out"}
		f.idps[slug] = view
		reply(200, map[string]any{"success": true, "identityProvider": view})
	case len(parts) == 4:
		view, ok := f.idps[parts[3]]
		if !ok {
			reply(404, map[string]any{"message": "Identity provider not found", "code": "not_found"})
			return
		}
		oidc := view["oidc"].(map[string]any)
		switch r.Method {
		case http.MethodGet:
			reply(200, map[string]any{"identityProvider": view})
		case http.MethodPatch:
			// As the update schema: displayName takes 60 characters at most (the create copies a name of up to 100).
			if d, ok := body["displayName"].(string); ok && utf16Len(d) > 60 {
				reply(400, map[string]any{"message": "displayName: String must contain at most 60 character(s)", "code": "validation_error"})
				return
			}
			// As idJagIssuerProblem: the ID-JAG issuer is on the login issuer's origin.
			if j, ok := body["idJagIssuer"].(string); ok {
				iss, _ := body["issuer"].(string)
				if iss == "" {
					iss = oidc["issuer"].(string)
				}
				if u, err := url.Parse(iss); err != nil || j != u.Scheme+"://"+u.Host {
					reply(400, map[string]any{"message": "The ID-JAG issuer must be on the login issuer's origin."})
					return
				}
			}
			// As identity-providers.ts: the issuer is stored without trailing slashes, a new issuer needs the secret
			// (assertSecretsFollowEndpoints), and redirectUri follows redirect.
			if iss, ok := body["issuer"].(string); ok && iss != "" {
				body["issuer"] = strings.TrimRight(iss, "/")
				if body["issuer"] != oidc["issuer"] && body["clientSecret"] == nil {
					reply(400, map[string]any{"message": "Re-enter the client secret when you change the issuer or the token endpoint, so it is never sent to a server it was not entered for"})
					return
				}
			}
			for k, v := range body {
				switch k {
				case "name":
					view["name"] = v
				case "description":
					if v == "" {
						v = nil
					}
					view["description"] = v
				case "clientSecret":
				default:
					if s, isStr := v.(string); isStr && s == "" {
						continue // omitted keeps, as the API's optionalText
					}
					if k == "idJagIssuer" && v == nil {
						delete(oidc, k)
						continue
					}
					oidc[k] = v
				}
			}
			if oidc["redirect"] == "shared" {
				view["redirectUri"] = "https://authproxy.app/_auth/callback/oidc"
			} else {
				view["redirectUri"] = "https://authproxy.app/_auth/callback/oidc/" + view["id"].(string)
			}
			reply(200, map[string]any{"success": true, "identityProvider": view})
		case http.MethodDelete:
			if r.URL.Query().Get("confirm") != parts[3] {
				reply(400, map[string]any{"message": "confirm doesn't name the target", "code": "confirmation_mismatch"})
				return
			}
			if f.inUse[parts[3]] {
				reply(409, map[string]any{"message": "Still attached to 1 site (blog): detach it first", "code": "in_use"})
				return
			}
			delete(f.idps, parts[3])
			reply(200, map[string]any{"success": true})
		}
	}
}

// policyRulesView turns request rules into the API's view shapes (objects for providers and service accounts).
func policyRulesView(in map[string]any, current map[string]any) map[string]any {
	out := map[string]any{"emails": []any{}, "domains": []any{}, "requireIdentityProviders": []any{}, "serviceAccounts": []any{},
		"ipRanges": nil, "countries": nil, "groups": nil, "claim": nil, "github": nil}
	for k, v := range current {
		out[k] = v
	}
	for k, v := range in {
		switch k {
		case "requireIdentityProviders":
			list := []any{}
			for _, x := range v.([]any) {
				m := x.(map[string]any)
				item := map[string]any{"identityProvider": m["identityProvider"], "name": m["identityProvider"], "kind": "oidc"}
				if t, ok := m["tenants"]; ok {
					item["tenants"] = t
				}
				list = append(list, item)
			}
			out[k] = list
		case "serviceAccounts":
			list := []any{}
			for _, x := range v.([]any) {
				list = append(list, map[string]any{"serviceAccount": x, "name": x})
			}
			out[k] = list
		case "groups", "claim":
			if v == nil {
				out[k] = nil
				continue
			}
			m := v.(map[string]any)
			m["name"] = m["identityProvider"]
			out[k] = m
		case "github":
			if v == nil {
				out[k] = nil
				continue
			}
			m := v.(map[string]any)
			for _, f := range []string{"orgs", "teams"} {
				if m[f] == nil {
					m[f] = []any{}
				}
			}
			out[k] = m
		default:
			out[k] = v
		}
	}
	return out
}

// accessPolicies behaves like access_policies_*: an update replaces each rules field given, keeps the omitted ones,
// and null removes a condition.
func (f *fakeAPI) accessPolicies(w http.ResponseWriter, r *http.Request, parts []string, body map[string]any) {
	reply := func(status int, v any) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	switch {
	case len(parts) == 3 && r.Method == http.MethodGet:
		reply(200, map[string]any{"accessPolicies": []any{}})
	case len(parts) == 3 && r.Method == http.MethodPost:
		slug, _ := body["slug"].(string)
		if slug == "" {
			slug = strings.ToLower(strings.ReplaceAll(body["name"].(string), " ", "-"))
		}
		effect, _ := body["effect"].(string)
		if effect == "" {
			effect = "allow"
		}
		var desc any
		if d, _ := body["description"].(string); d != "" {
			desc = d
		}
		view := map[string]any{"id": "ap_" + slug, "slug": slug, "name": body["name"], "description": desc, "effect": effect,
			"rules": policyRulesView(body["rules"].(map[string]any), nil), "rulesVersion": 2, "rulesEditable": true,
			"allowsEveryone": false, "warnings": []any{}, "attachedSites": []any{}}
		f.policies[slug] = view
		reply(200, map[string]any{"success": true, "accessPolicy": view})
	case len(parts) == 4:
		view, ok := f.policies[parts[3]]
		if !ok {
			reply(404, map[string]any{"message": "Access policy not found", "code": "not_found"})
			return
		}
		switch r.Method {
		case http.MethodGet:
			reply(200, map[string]any{"accessPolicy": view})
		case http.MethodPatch:
			for k, v := range body {
				switch k {
				case "rules":
					view["rules"] = policyRulesView(v.(map[string]any), view["rules"].(map[string]any))
				case "description":
					if v == "" {
						v = nil
					}
					view[k] = v
				default:
					view[k] = v
				}
			}
			reply(200, map[string]any{"success": true, "accessPolicy": view, "affectedSites": []any{}})
		case http.MethodDelete:
			if r.URL.Query().Get("confirm") != parts[3] {
				reply(400, map[string]any{"message": "confirm doesn't name the target", "code": "confirmation_mismatch"})
				return
			}
			if f.inUse[parts[3]] {
				reply(409, map[string]any{"message": "Attached to 1 site (blog): detach it first", "code": "in_use"})
				return
			}
			delete(f.policies, parts[3])
			reply(200, map[string]any{"success": true})
		}
	}
}
