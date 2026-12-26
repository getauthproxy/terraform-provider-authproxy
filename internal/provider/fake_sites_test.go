package provider

// The fake API's sites, for the attachments: sites_create (the built-ins google + github and the site's own
// "<slug>-access" policy attached, as createSite does), sites_get (the attachment fields only), sites_delete, and the
// sites_attach_* / sites_detach_* rules of identity-providers.ts, access-policies.ts, service-accounts.ts,
// mcp-servers.ts, registered-clients.ts and rate-limit-policies.ts.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

type fakeAttachedServer struct {
	slug, namespace string
	enabled         bool
	filter          any // nil or {"mode","tools"}
	scope           any // nil or a string
	toolRules       any // nil or the view's list
	guard           string
	events          bool
}

type fakeSite struct {
	slug, siteType string
	name           string
	settings       map[string]any // the site-level fields of the view (authproxy_site), see newFakeSettings
	idps, policies []string
	accounts       []string
	servers        []*fakeAttachedServer
	clients        []string
	limits         map[string]string // scope → policy
	tools          []string          // tool rules, in attach order
	toolPolicy     map[string]string
	parts          *fakeParts // fake_site_parts_test.go
}

var fakeNamespaceRE = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)

func (s *fakeSite) view(servers map[string]*fakeMCPServer, old bool) map[string]any {
	refs := func(slugs []string) []any {
		out := []any{}
		for _, x := range slugs {
			out = append(out, map[string]any{"slug": x, "name": x})
		}
		return out
	}
	attached := []any{}
	for _, a := range s.servers {
		// `enabled` is the effective switch (the server's AND the attachment's), `attachmentEnabled` the attachment's.
		on := a.enabled && (servers[a.slug] == nil || servers[a.slug].enabled)
		attached = append(attached, map[string]any{"slug": a.slug, "name": a.slug, "namespace": a.namespace, "enabled": on,
			"identityHeaders": false, "signedJwt": false, "toolRules": a.toolRules, "toolRulesRevision": fakeRevision(a.toolRules), "attachmentEnabled": a.enabled,
			"toolFilterOverride": a.filter, "requiredScopeOverride": a.scope, "toolGuard": a.guard, "events": a.events})
		if old {
			m := attached[len(attached)-1].(map[string]any)
			delete(m, "attachmentEnabled")
			delete(m, "toolFilterOverride")
			delete(m, "requiredScopeOverride")
		}
	}
	limit := func(scope string) any {
		if p, ok := s.limits[scope]; ok {
			return map[string]any{"slug": p, "name": p}
		}
		return nil
	}
	tools := []any{}
	for _, t := range s.tools {
		tools = append(tools, map[string]any{"tool": t, "policy": map[string]any{"slug": s.toolPolicy[t], "name": s.toolPolicy[t]}})
	}
	v := map[string]any{"slug": s.slug, "siteType": s.siteType, "identityProviders": refs(s.idps), "accessPolicies": refs(s.policies),
		"serviceAccounts": refs(s.accounts), "mcpServers": attached, "registeredClients": refs(s.clients),
		"rateLimits": map[string]any{"caller": limit("caller"), "site": limit("site"), "tools": tools},
		"id":         "site_" + s.slug, "name": s.name, "subdomain": s.slug, "url": "https://" + s.slug + ".on.example.test"}
	for k, x := range s.settings {
		v[k] = x
	}
	v["pathRulesRevision"] = fakeRevision(s.settings["pathRules"])
	return v
}

// moveTo: attach semantics shared by the ordered kinds (append when new; `position` moves it, shifting the others).
func moveTo(list []string, slug string, position any) []string {
	has := false
	for _, x := range list {
		has = has || x == slug
	}
	if !has {
		list = append(list, slug)
	}
	p, ok := position.(float64)
	if !ok {
		return list
	}
	others := []string{}
	for _, x := range list {
		if x != slug {
			others = append(others, x)
		}
	}
	i := min(int(p), len(others))
	return append(others[:i], append([]string{slug}, others[i:]...)...)
}

func without(list []string, slug string) []string {
	out := []string{}
	for _, x := range list {
		if x != slug {
			out = append(out, x)
		}
	}
	return out
}

func (f *fakeAPI) sites(w http.ResponseWriter, r *http.Request, parts []string, body map[string]any) {
	reply := func(status int, v any) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	refuse := func(status int, code, msg string) { reply(status, map[string]any{"message": msg, "code": code}) }
	if len(parts) == 3 && r.Method == http.MethodPost {
		slug, _ := body["slug"].(string)
		siteType, _ := body["siteType"].(string)
		if siteType == "" {
			siteType = "web"
		}
		name, _ := body["name"].(string)
		idps := []string{"google", "github"}
		if p, ok := body["allowedProviders"].([]any); ok {
			idps = nil
			for _, x := range p {
				idps = append(idps, x.(string))
			}
		}
		settings := newFakeSettings()
		backend, _ := body["backendUrl"].(string)
		switch {
		case body["template"] != nil:
			tpl := body["template"].(string)
			siteType = map[string]string{"sample_app": "web", "public_mcp": "mcp", "openapi_petstore": "mcp"}[tpl]
			settings["template"] = tpl
			settings["backendUrl"] = "https://demo.example.test/" + tpl
			if tpl == "sample_app" {
				settings["identityAssertionMethod"] = "signed_jwt"
			}
		case body["tunnel"] != nil:
			hint, _ := body["tunnel"].(map[string]any)["localUrlHint"].(string)
			settings["backendUrl"] = fakeTunnelSentinel
			settings["tunnel"] = fakeTunnelView(true, hint)
		default:
			if msg := fakeBackendRefusal(backend); msg != "" {
				refuse(400, "local_backend", msg)
				return
			}
			if siteType == "web" && fakeHasPath(backend) {
				refuse(400, "invalid", "Backend URL must be an origin (no path)")
				return
			}
			settings["backendUrl"] = backend
		}
		if _, taken := f.siteMap[slug]; taken {
			refuse(409, "slug_taken", "That slug is taken")
			return
		}
		s := &fakeSite{slug: slug, name: name, siteType: siteType, idps: idps, policies: []string{slug + "-access"},
			limits: map[string]string{}, toolPolicy: map[string]string{}, settings: settings}
		f.siteMap[slug] = s
		reply(200, map[string]any{"success": true, "site": s.view(f.servers, f.oldSiteViews)})
		return
	}
	if len(parts) == 3 && r.Method == http.MethodGet {
		list := []any{}
		for _, s := range f.siteMap {
			list = append(list, s.view(f.servers, f.oldSiteViews))
		}
		reply(200, map[string]any{"sites": list})
		return
	}
	if len(parts) < 4 {
		refuse(404, "not_found", "Not found")
		return
	}
	s, ok := f.siteMap[parts[3]]
	if !ok {
		refuse(404, "not_found", "Site not found")
		return
	}
	done := func() { reply(200, map[string]any{"success": true, "site": s.view(f.servers, f.oldSiteViews)}) }
	if len(parts) == 4 {
		switch r.Method {
		case http.MethodGet:
			reply(200, map[string]any{"site": s.view(f.servers, f.oldSiteViews)})
		case http.MethodDelete:
			if f.member {
				refuse(403, "forbidden", "Your role can't delete sites")
				return
			}
			if c := r.URL.Query().Get("confirm"); c != "" && !strings.EqualFold(c, s.name) {
				refuse(400, "confirmation_mismatch", "confirm must be the site's name")
				return
			}
			delete(f.siteMap, s.slug)
			reply(200, map[string]any{"success": true})
		}
		return
	}
	str := func(k string) string { v, _ := body[k].(string); return v }
	action := strings.Join(parts[4:], "/")
	bearerOnly := func(what string) bool {
		if s.siteType == "web" {
			refuse(422, "wrong_site_type", what+" apply to MCP and API sites only; change the site type first")
			return false
		}
		return true
	}
	if f.sitePart(s, r, action, body, reply, refuse) || f.siteSetting(s, action, body, reply, refuse) {
		return
	}
	switch action {
	case "identity-providers/attach", "identity-providers/detach":
		idp := str("identityProvider")
		if _, ok := f.idps[idp]; !ok && idp != "google" && idp != "github" && idp != "microsoft" {
			refuse(404, "not_found", fmt.Sprintf("Identity provider %q not found", idp))
			return
		}
		if action == "identity-providers/attach" {
			s.idps = moveTo(s.idps, idp, body["position"])
		} else if has(s.idps, idp) {
			if s.siteType == "web" && len(s.idps) == 1 {
				refuse(422, "last_identity_provider", "A web site needs at least one identity provider; attach another one first")
				return
			}
			// identity-providers.ts: the site's backend exchanging users' tokens from it keeps it attached.
			if c, _ := s.settings["backendAuthConfig"].(map[string]any); s.settings["backendAuthMethod"] == "token_exchange" &&
				c["identityProvider"] == idp && c["subject"] == "idp_token" {
				refuse(409, "in_use", "The site's backend exchanges users' tokens from this identity provider. Change their authentication first")
				return
			}
			s.idps = without(s.idps, idp)
		}
	case "access-policies/attach", "access-policies/detach":
		p := str("accessPolicy")
		if _, ok := f.policies[p]; !ok && p != s.slug+"-access" {
			refuse(404, "not_found", fmt.Sprintf("Access policy %q not found", p))
			return
		}
		if action == "access-policies/attach" {
			s.policies = moveTo(s.policies, p, body["position"])
		} else {
			s.policies = without(s.policies, p)
		}
	case "service-accounts/attach", "service-accounts/detach":
		a := str("serviceAccount")
		if _, ok := f.accounts[a]; !ok {
			refuse(404, "not_found", fmt.Sprintf("Service account %q not found", a))
			return
		}
		if action == "service-accounts/detach" {
			s.accounts = without(s.accounts, a)
		} else {
			if !bearerOnly("Service accounts") {
				return
			}
			if !has(s.accounts, a) {
				s.accounts = append(s.accounts, a)
			}
		}
	case "registered-clients/attach", "registered-clients/detach":
		c := str("registeredClient")
		if _, ok := f.clients[c]; !ok {
			refuse(404, "not_found", fmt.Sprintf("Registered client %q not found", c))
			return
		}
		if action == "registered-clients/detach" {
			s.clients = without(s.clients, c)
		} else {
			if !bearerOnly("Registered clients") {
				return
			}
			if !has(s.clients, c) {
				s.clients = append(s.clients, c)
			}
		}
	case "mcp-servers/tool-rules":
		// tool-rules.ts applyToolRulesUpdate: an mcp site, an attached server; the view fills the defaults.
		if s.siteType != "mcp" {
			refuse(400, "tool_rules_unsupported", "Tool rules are for mcp sites")
			return
		}
		var current *fakeAttachedServer
		for _, a := range s.servers {
			if a.slug == str("mcpServer") {
				current = a
			}
		}
		if current == nil {
			refuse(404, "not_found", fmt.Sprintf("MCP server %q is not attached to this site", str("mcpServer")))
			return
		}
		if staleRevision(body, current.toolRules) {
			refuse(409, "tool_rules_changed_concurrently", "The rules of this server changed while this edit was being saved.")
			return
		}
		rules := asList(body["toolRules"])
		// tool-rules.ts: a change that removes or narrows a confirm rule names the site (the fake: any that isn't kept whole).
		for _, old := range asList(current.toolRules) {
			o := old.(map[string]any)
			kept := o["confirm"] == nil
			for _, x := range rules {
				n := x.(map[string]any)
				kept = kept || (n["confirm"] != nil && fmt.Sprint(n["tools"]) == fmt.Sprint(o["tools"]))
			}
			if !kept && body["confirm"] != s.slug {
				refuse(400, "confirmation_mismatch", "This change removes or narrows a rule that makes a person confirm tool calls.")
				return
			}
		}
		if len(rules) == 0 {
			current.toolRules = nil
		} else {
			views := []any{}
			for _, x := range rules {
				r := x.(map[string]any)
				list := func(k string, def []any) []any {
					out := []any{}
					for _, v := range asList(r[k]) {
						out = append(out, strings.TrimSpace(v.(string)))
					}
					if len(out) == 0 {
						return def
					}
					return out
				}
				policies := []any{}
				for _, p := range asList(r["policies"]) {
					if _, ok := f.policies[p.(string)]; !ok && !strings.HasSuffix(p.(string), "-access") {
						refuse(400, "invalid_tool_rules", fmt.Sprintf("toolRules[0].policies[0]: Access policy %q not found", p))
						return
					}
					policies = append(policies, map[string]any{"slug": p, "name": p})
				}
				view := map[string]any{"kinds": list("kinds", []any{"tool"}), "tools": list("tools", []any{}),
					"except": list("except", []any{}), "uris": list("uris", []any{}), "policies": policies}
				if r["confirm"] != nil {
					view["confirm"] = r["confirm"] // absent otherwise, as the dashboard
				}
				views = append(views, view)
			}
			current.toolRules = views
		}
		// tool-rules.ts: names the server doesn't offer are saved, with a warning (here: names starting with "typo").
		warnings := []any{}
		for _, x := range rules {
			for _, t := range asList(x.(map[string]any)["tools"]) {
				if strings.HasPrefix(t.(string), "typo") {
					warnings = append(warnings, map[string]any{"path": "toolRules", "message": "These names are not among the tools this server offers: " + t.(string)})
				}
			}
		}
		reply(200, map[string]any{"success": true, "site": s.view(f.servers, f.oldSiteViews), "warnings": warnings})
		return
	case "mcp-servers/tool-guard", "mcp-servers/events":
		for _, a := range s.servers {
			if a.slug != str("mcpServer") {
				continue
			}
			if action == "mcp-servers/events" {
				a.events = body["events"] == true
			} else if f.toolGuardOff && str("mode") != "off" {
				refuse(503, "tool_guard_disabled", "The tool change guard isn't available on this deployment yet. off is always accepted.")
				return
			} else {
				a.guard = str("mode")
			}
			done()
			return
		}
		refuse(404, "not_found", fmt.Sprintf("MCP server %q is not attached to this site", str("mcpServer")))
		return
	case "mcp-servers/attach":
		slug := str("mcpServer")
		if _, ok := f.servers[slug]; !ok {
			refuse(404, "not_found", fmt.Sprintf("MCP server %q not found", slug))
			return
		}
		if s.siteType != "mcp" {
			refuse(422, "wrong_site_type", "MCP servers can only be attached to MCP sites; change the site type first")
			return
		}
		var current *fakeAttachedServer
		taken := map[string]bool{}
		for _, a := range s.servers {
			if a.slug == slug {
				current = a
			} else {
				taken[a.namespace] = true
			}
		}
		if ns, ok := body["namespace"].(string); ok {
			if !fakeNamespaceRE.MatchString(ns) {
				refuse(400, "invalid_input", "Invalid namespace")
				return
			}
			if taken[ns] {
				refuse(409, "namespace_taken", fmt.Sprintf("Namespace %q is already used on this site", ns))
				return
			}
		}
		if current == nil {
			ns := slug
			for i := 2; taken[ns]; i++ {
				ns = fmt.Sprintf("%s-%d", slug, i)
			}
			current = &fakeAttachedServer{slug: slug, namespace: ns, enabled: true, guard: "off"}
			s.servers = append(s.servers, current)
		}
		if ns, ok := body["namespace"].(string); ok {
			current.namespace = ns
		}
		if e, ok := body["enabled"].(bool); ok {
			current.enabled = e
		}
		if v, ok := body["toolFilterOverride"]; ok {
			current.filter = v
		}
		if v, ok := body["requiredScopeOverride"]; ok {
			if sv, isStr := v.(string); isStr {
				v = strings.TrimSpace(sv)
			}
			current.scope = v
		}
		order := []string{}
		for _, a := range s.servers {
			order = append(order, a.slug)
		}
		order = moveTo(order, slug, body["position"])
		byslug := map[string]*fakeAttachedServer{}
		for _, a := range s.servers {
			byslug[a.slug] = a
		}
		s.servers = nil
		for _, x := range order {
			s.servers = append(s.servers, byslug[x])
		}
	case "mcp-servers/detach":
		slug := str("mcpServer")
		if _, ok := f.servers[slug]; !ok {
			refuse(404, "not_found", fmt.Sprintf("MCP server %q not found", slug))
			return
		}
		kept := []*fakeAttachedServer{}
		for _, a := range s.servers {
			if a.slug != slug {
				kept = append(kept, a)
			}
		}
		if s.parts != nil {
			delete(s.parts.guardrails, slug) // stored with the attachment
		}
		s.servers = kept
	case "rate-limit-policies/attach", "rate-limit-policies/tools/attach":
		p := str("policy")
		if _, ok := f.limits[p]; !ok {
			refuse(404, "not_found", fmt.Sprintf("Rate-limit policy %q not found", p))
			return
		}
		if s.siteType == "web" {
			refuse(422, "wrong_site_type", "Rate limits apply to bearer (API and MCP) traffic, so only MCP and API sites take them; change the site type first")
			return
		}
		if action == "rate-limit-policies/attach" {
			s.limits[str("scope")] = p
			break
		}
		tool := str("tool")
		active := 0
		for _, a := range s.servers {
			if a.enabled {
				active++
			}
		}
		if s.siteType != "mcp" || active == 0 {
			refuse(400, "not_federated", "Tool limits apply to a federated MCP site (one with MCP servers or APIs attached)")
			return
		}
		ns := tool[:strings.Index(tool, "__")]
		known := false
		for _, a := range s.servers {
			known = known || a.namespace == ns
		}
		if !known {
			refuse(400, "unknown_namespace", fmt.Sprintf("No server on this site uses the namespace %q", ns))
			return
		}
		if !has(s.tools, tool) {
			s.tools = append(s.tools, tool)
		}
		s.toolPolicy[tool] = p
	case "rate-limit-policies/detach":
		delete(s.limits, str("scope"))
	case "rate-limit-policies/tools/detach":
		s.tools = without(s.tools, str("tool"))
		delete(s.toolPolicy, str("tool"))
	default:
		refuse(404, "not_found", "Not found")
		return
	}
	done()
}

func has(list []string, x string) bool {
	for _, v := range list {
		if v == x {
			return true
		}
	}
	return false
}

const fakeTunnelSentinel = "https://tunnel.authproxy.internal"

// newFakeSettings: a new site's settings as createSite stores them.
func newFakeSettings() map[string]any {
	return map[string]any{"backendUrl": nil, "template": nil, "tunnel": nil, "enabled": true, "sessionDuration": 86400.0,
		"sessionRefresh": true, "sessionMaxLifetime": 604800.0, "attributeMaxAge": nil, "cimdEnabled": true, "dcrEnabled": true,
		"cimdAllowedHosts": nil, "codeMode": "off", "mcpApps": false, "idJag": false, "accessRequests": false,
		"backendAuthMethod": "shared_secret", "backendAuthConfig": nil, "identityAssertionMethod": "none", "identityAssertionConfig": nil,
		"pathRules": []any{}, "publicRequestsPerMinute": 120.0, "appAddress": "backend"}
}

func fakeTunnelView(active bool, hint string) map[string]any {
	var h any
	if hint != "" {
		h = hint
	}
	return map[string]any{"active": active, "status": "never_connected", "localUrlHint": h}
}

func asList(v any) []any { l, _ := v.([]any); return l }

func fakeHasPath(u string) bool {
	parsed, err := url.Parse(u)
	return err == nil && parsed.Path != "" && parsed.Path != "/"
}

func fakeBackendRefusal(u string) string {
	switch {
	case u == "":
		return "Backend URL is required"
	case strings.Contains(u, "localhost") || strings.Contains(u, "127.0.0.1"):
		return "A local address can't be a backend: use a tunnel"
	}
	return ""
}

// siteSetting: the site-level writes of authproxy_site (sites.ts, tunnels.ts rules); false when action is another one.
func (f *fakeAPI) siteSetting(s *fakeSite, action string, body map[string]any, reply func(int, any), refuse func(int, string, string)) bool {
	set := s.settings
	done := func() { reply(200, map[string]any{"success": true, "site": s.view(f.servers, f.oldSiteViews)}) }
	switch action {
	case "type":
		t, _ := body["siteType"].(string)
		// sites.ts applySiteTypeUpdate: a web site's backend must be an origin; leaving mcp clears MCP Apps (Code Mode
		// stays as stored).
		if u, _ := set["backendUrl"].(string); t == "web" && fakeHasPath(u) {
			refuse(400, "invalid", "A web site's backend URL must not include a path. Change the backend URL to an origin first.")
			return true
		}
		if rules, _ := set["pathRules"].([]any); t == "mcp" && len(rules) > 0 {
			refuse(400, "path_rules_unsupported", "This site has path rules, which mcp sites do not use. Remove them on the Access tab first.")
			return true
		}
		if t != "mcp" {
			set["mcpApps"] = false
		}
		if t == "web" {
			set["idJag"] = false
		}
		s.siteType = t
	case "backend":
		u, _ := body["backendUrl"].(string)
		if msg := fakeBackendRefusal(u); msg != "" {
			refuse(400, "local_backend", msg)
			return true
		}
		if s.siteType == "web" && fakeHasPath(u) {
			refuse(400, "invalid", "Backend URL must be an origin (no path)")
			return true
		}
		set["backendUrl"] = u
		if t, ok := set["tunnel"].(map[string]any); ok {
			t["active"] = false
		}
	case "tunnel":
		t, _ := set["tunnel"].(map[string]any)
		if body["enable"] == true {
			if t == nil {
				t = fakeTunnelView(true, "")
				set["tunnel"] = t
			}
			t["active"] = true
			set["backendUrl"] = fakeTunnelSentinel
		} else if t == nil || t["active"] != true {
			refuse(400, "not_tunnel_site", "This site isn't served through AuthProxy Tunnel")
			return true
		}
		if h, ok := body["localUrlHint"]; ok {
			t["localUrlHint"] = h
		}
	case "session":
		for _, k := range []string{"sessionDuration", "sessionRefresh", "sessionMaxLifetime", "attributeMaxAge"} {
			if v, ok := body[k]; ok {
				set[k] = v
			}
		}
		if set["sessionDuration"].(float64) > set["sessionMaxLifetime"].(float64) {
			refuse(400, "invalid", "sessionDuration must not exceed sessionMaxLifetime")
			return true
		}
	case "client-registration":
		for _, k := range []string{"cimdEnabled", "dcrEnabled", "cimdAllowedHosts"} {
			if v, ok := body[k]; ok {
				set[k] = v
			}
		}
	case "identity-assertion":
		set["identityAssertionMethod"] = body["method"]
		set["identityAssertionConfig"] = nil
		if c, ok := body["config"].(map[string]any); ok && body["method"] == "signed_jwt" && len(c) > 0 {
			set["identityAssertionConfig"] = c
		}
	case "path-rules":
		// path-rules.ts applyPathRulesUpdate + access-rules normalizePathRulesInput (the view: policies as slug + name).
		if staleRevision(body, set["pathRules"]) {
			refuse(409, "changed_concurrently", "Somebody changed this since you read it.")
			return true
		}
		rules, _ := body["rules"].([]any)
		if len(rules) > 0 && s.siteType == "mcp" {
			refuse(400, "path_rules_unsupported", "Path rules are for web and api sites.")
			return true
		}
		// path-rules.ts: a token-exchange backend has no user to serve a public path with.
		for _, x := range rules {
			if x.(map[string]any)["action"] == "public" && set["backendAuthMethod"] == "token_exchange" {
				refuse(400, "public_path_token_exchange", "This site's backend uses token exchange, which needs a signed-in user: a public path has none. Use another backend authentication method first.")
				return true
			}
		}
		views := []any{}
		base := ""
		if u, _ := set["backendUrl"].(string); s.siteType == "api" && fakeHasPath(u) {
			parsed, _ := url.Parse(u)
			base = strings.ToLower(strings.TrimRight(parsed.Path, "/"))
		}
		for i, x := range rules {
			r := x.(map[string]any)
			p := strings.TrimSpace(r["path"].(string))
			if lp := strings.ToLower(strings.TrimPrefix(p, "=")); base != "" && (lp == base || strings.HasPrefix(lp, base+"/")) {
				refuse(400, "invalid_path_rules", fmt.Sprintf("rules[%d].path: Write paths relative to the backend base path %s", i, base))
				return true
			}
			if r["action"] == "public" && len(p) > 1 && strings.HasSuffix(p, "/") && p != "=/" {
				p = strings.TrimSuffix(p, "/")
			}
			var methods any
			if ms, ok := r["methods"].([]any); ok {
				up := []any{}
				for _, m := range ms {
					up = append(up, strings.ToUpper(m.(string)))
				}
				methods = up
			} else if r["action"] == "public" {
				methods = []any{"GET"}
			}
			policies := []any{}
			for _, x := range asList(r["policies"]) {
				slug := x.(string)
				if _, ok := f.policies[slug]; !ok && !strings.HasSuffix(slug, "-access") {
					refuse(404, "not_found", fmt.Sprintf("Access policy %q not found", slug))
					return true
				}
				policies = append(policies, map[string]any{"slug": slug, "name": slug})
			}
			if r["action"] == "restrict" && len(policies) == 0 {
				refuse(400, "invalid_path_rules", fmt.Sprintf("rules[%d].policies: A restrict rule needs at least one access policy", i))
				return true
			}
			views = append(views, map[string]any{"path": p, "action": r["action"], "methods": methods, "policies": policies,
				"ip": r["ip"], "country": r["country"]})
		}
		set["pathRules"] = views
		if v, ok := body["publicRequestsPerMinute"]; ok {
			if v == nil {
				v = 120.0
			}
			set["publicRequestsPerMinute"] = v
		}
	case "app":
		// app-integrations.ts applySiteApp: a web site on its own backend; null forgets the app (the view leaves it out).
		if body["app"] == nil {
			delete(set, "app")
			break
		}
		if s.siteType != "web" || set["template"] != nil {
			refuse(422, "app_not_applicable", "This app is a web app: it needs a web site on your own backend.")
			return true
		}
		set["app"] = body["app"]
	case "app-address":
		if u, _ := set["backendUrl"].(string); u == fakeTunnelSentinel || set["template"] != nil {
			refuse(422, "app_address_not_applicable", "This choice has no effect on this site.")
			return true
		}
		set["appAddress"] = body["appAddress"]
	case "access-requests":
		if f.member {
			refuse(403, "forbidden", "Only owners and admins can change this")
			return true
		}
		set["accessRequests"] = body["enabled"]
	case "id-jag":
		if f.member {
			refuse(403, "forbidden", "Only owners and admins can change this")
			return true
		}
		// id-jag.ts applyIdJagUpdate: the switch first, then the type; off is always accepted.
		if body["enabled"] == true && f.idJagOff {
			refuse(409, "id_jag_disabled", "Enterprise-managed authorization (ID-JAG) is not available yet on this deployment.")
			return true
		}
		if body["enabled"] == true && s.siteType != "mcp" && s.siteType != "api" {
			refuse(400, "id_jag_not_api", "ID-JAG is for MCP and API sites")
			return true
		}
		set["idJag"] = body["enabled"]
	case "mcp-apps":
		if f.member {
			refuse(403, "forbidden", "Only owners and admins can change this")
			return true
		}
		if body["mcpApps"] == true && s.siteType != "mcp" {
			refuse(422, "not_mcp_site", "MCP Apps need an mcp site")
			return true
		}
		set["mcpApps"] = body["mcpApps"]
	case "enabled":
		set["enabled"] = body["enabled"]
	case "backend-auth":
		return f.backendAuth(s, body, reply, refuse)
	case "code-mode":
		// code-mode.ts applyCodeModeUpdate: off always; else a federated mcp site, then an eligible organization.
		cm, _ := body["codeMode"].(string)
		if cm != "off" {
			active := false
			for _, a := range s.servers {
				active = active || (a.enabled && (f.servers[a.slug] == nil || f.servers[a.slug].enabled))
			}
			if s.siteType != "mcp" || !active {
				refuse(400, "not_federated", "Code Mode applies only to mcp sites in MCP federation mode (at least one MCP server or REST API attached and on).")
				return true
			}
			if !f.codeModeEligible {
				refuse(400, "not_eligible", "Code Mode needs at least one real sign-in in this organization: a user must have signed in to one of its sites through AuthProxy. Sign in to any site once, then try again.")
				return true
			}
		}
		set["codeMode"] = cm
	default:
		return false
	}
	done()
	return true
}

// fakeRevealedSecret: the shared secret a backend-auth write mints (it must never reach Terraform's state).
const fakeRevealedSecret = "fake-revealed-origin-secret"

// backendAuth: sites.ts applyBackendAuthUpdate + token-exchange.ts resolveExchangeTarget (the rules a test can reach).
func (f *fakeAPI) backendAuth(s *fakeSite, body map[string]any, reply func(int, any), refuse func(int, string, string)) bool {
	set := s.settings
	method, _ := body["method"].(string)
	config, _ := body["config"].(map[string]any)
	var revealed any
	switch method {
	case "none":
		set["backendAuthConfig"] = nil
	case "shared_secret":
		set["backendAuthConfig"] = nil
		if h, _ := config["headerName"].(string); strings.TrimSpace(h) != "" {
			set["backendAuthConfig"] = map[string]any{"headerName": strings.TrimSpace(h)}
		}
		if body["rotate"] == true {
			f.rotations++
			revealed = fakeRevealedSecret
		}
	case "token_exchange":
		for _, r := range asList(set["pathRules"]) {
			if r.(map[string]any)["action"] == "public" {
				refuse(400, "public_path_token_exchange", "This site has public paths, which a token-exchange backend cannot serve (there is no user). Remove them on the Access tab first.")
				return true
			}
		}
		slug, _ := config["identityProvider"].(string)
		idp, ok := f.idps[slug]
		if !ok {
			refuse(404, "not_found", fmt.Sprintf("Identity provider %q not found (built-in providers cannot be exchange targets)", slug))
			return true
		}
		if config["subject"] == "idp_token" {
			if te, _ := idp["tokenExchange"].(map[string]any); te == nil || te["retainUserTokens"] != true {
				refuse(400, "", fmt.Sprintf("%q does not keep users' tokens. Turn on \"Keep users' tokens for token exchange\" on the identity provider first", idp["name"]))
				return true
			}
			if !has(s.idps, slug) {
				refuse(422, "token_exchange_unavailable", fmt.Sprintf("Users of %s don't sign in through %q, so no user token exists to exchange. Attach it on the site's Sign-in tab first", s.name, idp["name"]))
				return true
			}
		}
		set["backendAuthConfig"] = config
	default:
		refuse(400, "validation_error", "method: Invalid discriminator value")
		return true
	}
	set["backendAuthMethod"] = method
	out := map[string]any{"success": true, "site": s.view(f.servers, f.oldSiteViews)}
	if revealed != nil {
		out["revealedCredential"] = revealed
	}
	reply(200, out)
	return true
}
