package provider

// The fake API's sites, for the attachments: sites_create (the built-ins google + github and the site's own
// "<slug>-access" policy attached, as createSite does), sites_get (the attachment fields only), sites_delete, and the
// sites_attach_* / sites_detach_* rules of identity-providers.ts, access-policies.ts, service-accounts.ts,
// mcp-servers.ts, registered-clients.ts and rate-limit-policies.ts.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
)

type fakeAttachedServer struct {
	slug, namespace string
	enabled         bool
	filter          any // nil or {"mode","tools"}
	scope           any // nil or a string
}

type fakeSite struct {
	slug, siteType string
	idps, policies []string
	accounts       []string
	servers        []*fakeAttachedServer
	clients        []string
	limits         map[string]string // scope → policy
	tools          []string          // tool rules, in attach order
	toolPolicy     map[string]string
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
			"identityHeaders": false, "signedJwt": false, "toolRules": nil, "attachmentEnabled": a.enabled,
			"toolFilterOverride": a.filter, "requiredScopeOverride": a.scope})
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
	return map[string]any{"slug": s.slug, "siteType": s.siteType, "identityProviders": refs(s.idps), "accessPolicies": refs(s.policies),
		"serviceAccounts": refs(s.accounts), "mcpServers": attached, "registeredClients": refs(s.clients),
		"rateLimits": map[string]any{"caller": limit("caller"), "site": limit("site"), "tools": tools}}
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
		s := &fakeSite{slug: slug, siteType: siteType, idps: []string{"google", "github"}, policies: []string{slug + "-access"},
			limits: map[string]string{}, toolPolicy: map[string]string{}}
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
			current = &fakeAttachedServer{slug: slug, namespace: ns, enabled: true}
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
