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
	limits   map[string]map[string]any // rate-limit policies: slug → view
	servers  map[string]*fakeMCPServer // MCP servers: slug → server
	clients  map[string]map[string]any // registered clients: slug → view
	siteMap  map[string]*fakeSite      // sites (made by the tests through the API): slug → site
	// inUse: deletes of these slugs answer 409 in_use (still attached to a site).
	inUse map[string]bool
	// destinations, connProviders: export destinations and connection providers, slug → view. connected: providers someone
	// connected an account through.
	destinations, connProviders map[string]map[string]any
	connected                   map[string]bool
	seq                         int // a counter for the ids the fake mints
	// oldSiteViews: site views as a dashboard before 2026-12-19 answered them (no attachmentEnabled).
	oldSiteViews bool
	// exchangeUsers: identity providers whose users' tokens something exchanges (retainUserTokens can't go off).
	exchangeUsers map[string]bool
	// codeModeEligible: someone has signed in to one of the organization's sites (Code Mode can go on); rotations: the
	// backend shared secrets minted.
	codeModeEligible bool
	rotations        int
	// idJagOff: the dashboard's ID_JAG switch is off (turning ID-JAG on answers 409 id_jag_disabled).
	idJagOff bool
	// toolGuardOff: TOOL_GUARD is off (turning the change guard on answers 503).
	toolGuardOff bool
	// signInPageDown: the site's app doesn't answer the sign-in page. domainChecks: checks until a custom domain is active
	// (0: the first one; negative: never).
	signInPageDown bool
	domainChecks   int
	// member: the caller is a member (lib/permissions.ts: sites:create and sites:edit, not sites:delete nor the
	// owner/admin site switches).
	member bool
	// operatorView: the caller sees the organization only through the operator view (orgs_list role "operator").
	operatorView bool
	// missingOps: operations the fake's operation index leaves out (an older or renamed registry).
	missingOps map[string]bool
	// versions: writes per "collection/slug" (fake_versions_test.go).
	versionMu sync.Mutex
	versions  map[string]int
}

func newFakeAPI(org string) *fakeAPI {
	return &fakeAPI{org: org, destinations: map[string]map[string]any{}, connProviders: map[string]map[string]any{}, connected: map[string]bool{}, accounts: map[string]map[string]any{}, idps: map[string]map[string]any{}, policies: map[string]map[string]any{}, limits: map[string]map[string]any{}, servers: map[string]*fakeMCPServer{}, clients: map[string]map[string]any{}, siteMap: map[string]*fakeSite{}, inUse: map[string]bool{}, exchangeUsers: map[string]bool{}, versions: map[string]int{}}
}

func (f *fakeAPI) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	raw, _ := io.ReadAll(r.Body)
	var body map[string]any
	_ = json.Unmarshal(raw, &body)
	if r.Header.Get(fromProviderHeader) != "" && unlistedOperation(w, r) {
		return
	}
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if r.URL.Path == "/api/orgs" && r.Method == http.MethodGet {
		// orgs_list: the caller's organizations (the fake's one; the harness acts as its owner).
		role := "owner"
		if f.operatorView {
			role = "operator"
		}
		w.WriteHeader(200)
		_ = json.NewEncoder(w).Encode(map[string]any{"organizations": []any{map[string]any{
			"id": "org_fake", "name": "Acme", "slug": f.org, "role": role, "subscriptionTier": "free", "createdAt": "2026-12-01T00:00:00.000Z"}}})
		return
	}
	if len(parts) == 3 && parts[0] == "api" && parts[1] == f.org && parts[2] == "workload-identity-presets" && r.Method == http.MethodGet {
		w.WriteHeader(200)
		_, _ = io.WriteString(w, fakePresetCatalogue)
		return
	}
	if r.URL.Path == "/api/_manifest" && r.URL.Query().Get("index") == "true" && r.Method == http.MethodGet {
		// manifest_get's index: the operations this provider calls (the fake implements them).
		ops := []any{}
		for _, id := range requiredOperations() {
			if !f.missingOps[id] {
				ops = append(ops, map[string]any{"operationId": id})
			}
		}
		w.WriteHeader(200)
		_ = json.NewEncoder(w).Encode(map[string]any{"openapi": "3.1.0", "info": map[string]any{"x-registry-hash": "fake"}, "operations": ops})
		return
	}
	if len(parts) == 3 && parts[0] == "api" && parts[1] != f.org && parts[2] == "sites" && r.Method == http.MethodGet {
		// sites_list resolves the organization softly: no sites, not a 404, for one the caller can't see.
		w.WriteHeader(200)
		_, _ = io.WriteString(w, `{"sites":[]}`)
		return
	}
	if len(parts) >= 3 && parts[0] == "api" && parts[1] == f.org && parts[2] == "sites" {
		f.sites(w, r, parts, body)
		return
	}
	if len(parts) >= 3 && parts[0] == "api" && parts[1] == f.org && parts[2] == "mcp-servers" {
		f.mcpServers(w, r, parts, body)
		return
	}
	if len(parts) >= 3 && parts[0] == "api" && parts[1] == f.org && parts[2] == "registered-clients" {
		f.registeredClients(w, r, parts, body)
		return
	}
	if len(parts) >= 3 && parts[0] == "api" && parts[1] == f.org && parts[2] == "rate-limit-policies" {
		f.rateLimitPolicies(w, r, parts, body)
		return
	}
	if len(parts) >= 3 && parts[0] == "api" && parts[1] == f.org && parts[2] == "access-policies" {
		f.accessPolicies(w, r, parts, body)
		return
	}
	if len(parts) >= 3 && parts[0] == "api" && parts[1] == f.org && parts[2] == "identity-providers" {
		f.identityProviders(w, r, parts, body)
		return
	}
	if len(parts) >= 3 && parts[0] == "api" && parts[1] == f.org && f.connections(w, r, parts, body) {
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
			"scopes": body["scopes"], "rateLimitPolicy": nil, "tokens": []any{}, "federatedCredentials": []any{}}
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
		view["tokenExchange"], view["exchangeSecretConfigured"] = nil, false
		if te, ok := body["tokenExchange"].(map[string]any); ok {
			if msg := applyTokenExchange(view, oidc["issuer"].(string), te); msg != "" {
				reply(400, map[string]any{"message": msg})
				return
			}
		}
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
			// Token exchange, as updateIdentityProvider: the exchange secret follows the issuer, retainUserTokens can't go
			// off while something exchanges the users' tokens, an omitted block keeps the stored one.
			newIssuer, _ := body["issuer"].(string)
			if newIssuer == "" {
				newIssuer = oidc["issuer"].(string)
			}
			before, _ := view["tokenExchange"].(map[string]any)
			te, sentTE := body["tokenExchange"].(map[string]any)
			afterClient := ""
			if sentTE {
				afterClient, _ = te["clientId"].(string)
			} else if before != nil {
				afterClient, _ = before["clientId"].(string)
			}
			// assertSecretsFollowEndpoints: the exchange secret follows the issuer and the effective endpoint's origin.
			beforeEndpoint, afterEndpoint := oidc["issuer"].(string), newIssuer
			if ep, ok := before["tokenEndpoint"].(string); ok && ep != "" {
				beforeEndpoint = ep
			}
			if sentTE {
				if ep, ok := te["tokenEndpoint"].(string); ok && ep != "" {
					afterEndpoint = ep
				}
			} else if ep, ok := before["tokenEndpoint"].(string); ok && ep != "" {
				afterEndpoint = ep
			}
			exchangeMoved := !sameIssuer(newIssuer, oidc["issuer"].(string)) || originOf(beforeEndpoint) != originOf(afterEndpoint)
			if exchangeMoved && afterClient != "" && view["exchangeSecretConfigured"] == true && (!sentTE || te["exchangeClientSecret"] == nil) {
				reply(400, map[string]any{"message": "Re-enter the token-exchange client secret when you change the issuer or the token endpoint, so it is never sent to a server it was not entered for"})
				return
			}
			if sentTE && before != nil && before["retainUserTokens"] == true && te["retainUserTokens"] != true && f.exchangeUsers[parts[3]] {
				reply(409, map[string]any{"message": "Can't stop keeping users' tokens: Wiki (MCP server) exchange them. Change their authentication first", "code": "in_use"})
				return
			}
			if sentTE {
				if msg := applyTokenExchange(view, newIssuer, te); msg != "" {
					reply(400, map[string]any{"message": msg})
					return
				}
			} else if ep, ok := before["tokenEndpoint"].(string); ok && ep != "" && !sameOriginURL(ep, newIssuer) {
				reply(400, map[string]any{"message": "The token-exchange endpoint must stay on the identity provider's host; update it too"})
				return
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
				case "clientSecret", "tokenExchange":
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
		"ipRanges": nil, "countries": nil, "groups": nil, "claim": nil, "github": nil, "clients": nil}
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
		case "clients":
			if v == nil {
				out[k] = nil
				continue
			}
			m := v.(map[string]any)
			registered := []any{}
			for _, x := range asList(m["registered"]) {
				registered = append(registered, map[string]any{"registeredClient": x, "name": x})
			}
			out[k] = map[string]any{"registered": registered, "hosts": append([]any{}, asList(m["hosts"])...)}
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

// sameOriginURL compares URL origins as the server's sameOrigin does (lower-cased host, default port dropped).
func sameOriginURL(a, b string) bool {
	return originOf(a) != "" && originOf(a) == originOf(b)
}

// applyTokenExchange mirrors buildTokenExchangeColumns: the endpoint on the issuer's origin, a separate client with a
// secret (given, or stored and kept); a sent block replaces the stored one. Returns an error message, or "".
func applyTokenExchange(view map[string]any, issuer string, te map[string]any) string {
	endpoint, _ := te["tokenEndpoint"].(string)
	endpoint = strings.TrimSpace(endpoint)
	if endpoint != "" && !sameOriginURL(endpoint, issuer) {
		return "The token endpoint must be on the identity provider's own host (same origin as the issuer)"
	}
	clientID, _ := te["clientId"].(string)
	clientID = strings.TrimSpace(clientID)
	secret, _ := te["exchangeClientSecret"].(string)
	configured := false
	if clientID != "" {
		if secret == "" && view["exchangeSecretConfigured"] != true {
			return "A client secret is required for the separate token-exchange client"
		}
		configured = true
	}
	stored := map[string]any{"retainUserTokens": te["retainUserTokens"] == true, "tokenEndpoint": nil, "clientId": nil, "clientAuth": nil}
	if endpoint != "" {
		stored["tokenEndpoint"] = endpoint
	}
	if clientID != "" {
		stored["clientId"] = clientID
	}
	if a, ok := te["clientAuth"].(string); ok && a != "" {
		stored["clientAuth"] = a
	}
	view["tokenExchange"] = stored
	view["exchangeSecretConfigured"] = configured
	return ""
}

var rateLimitFields = []string{"requestsPerMinute", "requestsPerHour", "requestsPerDay", "requestsPerWeek", "requestsPerMonth"}

// rateLimitPolicies behaves like the dashboard's rate_limit_policies_*: a limit sent as null is removed, an omitted
// one kept, at least one must remain; "" clears the description.
func (f *fakeAPI) rateLimitPolicies(w http.ResponseWriter, r *http.Request, parts []string, body map[string]any) {
	reply := func(status int, v any) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	atLeastOne := func(v map[string]any) bool {
		for _, k := range rateLimitFields {
			if v[k] != nil {
				return true
			}
		}
		return false
	}
	switch {
	case len(parts) == 3 && r.Method == http.MethodGet:
		list := []any{}
		for _, v := range f.limits {
			list = append(list, v)
		}
		reply(200, map[string]any{"rateLimitPolicies": list})
	case len(parts) == 3 && r.Method == http.MethodPost:
		slug, _ := body["slug"].(string)
		if slug == "" {
			slug = strings.ToLower(strings.ReplaceAll(body["name"].(string), " ", "-"))
		}
		if _, taken := f.limits[slug]; taken {
			reply(409, map[string]any{"message": "A rate-limit policy with slug \"" + slug + "\" already exists", "code": "slug_taken"})
			return
		}
		view := map[string]any{"id": "rlp_" + slug, "slug": slug, "name": body["name"], "description": nil}
		if d, ok := body["description"].(string); ok && d != "" {
			view["description"] = d
		}
		for _, k := range rateLimitFields {
			view[k] = body[k]
		}
		if !atLeastOne(view) {
			reply(400, map[string]any{"message": "Set at least one limit (per minute, hour, day, week or month)"})
			return
		}
		f.limits[slug] = view
		reply(200, map[string]any{"success": true, "rateLimitPolicy": view})
	case len(parts) == 4:
		view, ok := f.limits[parts[3]]
		if !ok {
			reply(404, map[string]any{"message": "Rate-limit policy not found", "code": "not_found"})
			return
		}
		switch r.Method {
		case http.MethodGet:
			reply(200, map[string]any{"rateLimitPolicy": view})
		case http.MethodPatch:
			next := map[string]any{}
			for k, v := range view {
				next[k] = v
			}
			for k, v := range body {
				if k == "description" && v == "" {
					v = nil
				}
				next[k] = v
			}
			if !atLeastOne(next) {
				reply(400, map[string]any{"message": "Set at least one limit (per minute, hour, day, week or month)"})
				return
			}
			f.limits[parts[3]] = next
			reply(200, map[string]any{"success": true, "rateLimitPolicy": next})
		case http.MethodDelete:
			if r.URL.Query().Get("confirm") != parts[3] {
				reply(400, map[string]any{"message": "confirm doesn't name the target", "code": "confirmation_mismatch"})
				return
			}
			if f.inUse[parts[3]] {
				reply(409, map[string]any{"message": "This rate-limit policy is in use by service account ci. Remove it there first.", "code": "in_use"})
				return
			}
			delete(f.limits, parts[3])
			reply(200, map[string]any{"success": true})
		}
	}
}

// fakePresetCatalogue: one preset in workload_identity_presets_list's shape (a top-level and a nested claim).
const fakePresetCatalogue = `{"enabled":true,"presets":[{"id":"github-actions","label":"GitHub Actions",
"docs":"https://docs.github.com/actions/security-for-github-actions/security-hardening-your-deployments",
"issuers":[{"id":"github","label":"github.com","template":"https://token.actions.githubusercontent.com",
"params":[],"requiredAnyOf":["repository_id"],"pinnedFromIssuer":[],"selfHosted":false}],
"fields":[{"key":"repository_id","claim":"repository_id","path":null,"kind":"id","label":"Repository id",
"hint":"Settings","example":"123456","values":null,"wildcard":"none"},
{"key":"env","claim":"environment","path":["ctx","environment"],"kind":"name","label":"Environment","hint":"",
"example":"prod","values":["prod","staging"],"wildcard":"suffix"}],
"tenantWide":null,"sources":[{"url":"https://docs.github.com","readOn":"2026-12-17"}]}]}`
