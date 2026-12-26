package provider

// The fake API's parts of a site that have a read of their own: branding.ts, sign-in-page.ts, event-webhooks.ts,
// guardrails.ts and custom-domains/service.ts (the rules a test can reach).

import (
	"fmt"
	"net/http"
	"strings"
)

type fakeParts struct {
	branding    map[string]any
	brandingAt  int
	signInPage  any
	hosts       []any
	domain      map[string]any
	domainAfter int // checks until the domain is active; -1: never
	guardrails  map[string][]any
	guardrailID int
}

func (f *fakeAPI) partsOf(s *fakeSite) *fakeParts {
	if s.parts == nil {
		s.parts = &fakeParts{branding: map[string]any{"name": nil, "accent": nil, "logo": nil, "blocked": false, "updatedAt": nil}, hosts: []any{}, guardrails: map[string][]any{}}
	}
	return s.parts
}

// sitePart answers true when it handled the call.
func (f *fakeAPI) sitePart(s *fakeSite, r *http.Request, action string, body map[string]any, reply func(int, any), refuse func(int, string, string)) bool {
	p := f.partsOf(s)
	get := r.Method == http.MethodGet
	switch action {
	case "branding":
		if !get {
			for _, k := range []string{"name", "accent"} {
				if v, sent := body[k]; sent {
					p.branding[k] = v
				}
			}
			if p.branding["blocked"] == true && (body["name"] != nil || body["accent"] != nil || body["logo"] != nil) {
				refuse(403, "branding_blocked", "AuthProxy turned the name, logo and colour of this site off.")
				return true
			}
			if v, sent := body["logo"]; sent {
				p.branding["logo"] = nil
				if v != nil {
					p.branding["logo"] = map[string]any{"path": "/_auth/brand/" + fakeRevision(v) + ".png", "width": 64, "height": 64, "bytes": 100}
				}
			}
			p.brandingAt++
			p.branding["updatedAt"] = fmt.Sprintf("2026-12-01T00:00:00.%03dZ", p.brandingAt)
		}
		reply(200, map[string]any{"success": true, "branding": p.branding, "unchanged": false})
	case "sign-in-page":
		if !get {
			if body["path"] == nil {
				p.signInPage = nil
			} else if f.signInPageDown {
				refuse(422, "sign_in_page_check_failed", "Your app answered 404 instead of the page.")
				return true
			} else {
				p.signInPage = map[string]any{"path": body["path"], "assets": append([]any{}, asList(body["assets"])...)}
			}
		}
		out := map[string]any{"signInPage": p.signInPage}
		if !get && p.signInPage != nil {
			out["closedFiles"] = 0
			if len(asList(body["assets"])) == 0 {
				out["closedFiles"] = 2
			}
		}
		reply(200, out)
	case "event-webhooks":
		if !get {
			if s.siteType != "mcp" && len(asList(body["hosts"])) > 0 {
				refuse(422, "event_webhooks_site", "Only an mcp site has events to send.")
				return true
			}
			p.hosts = append([]any{}, asList(body["hosts"])...)
		}
		reply(200, map[string]any{"success": true, "hosts": p.hosts, "subscriptions": []any{}})
	case "mcp-servers/guardrails":
		f.fakeGuardrails(s, p, r, body, reply, refuse)
	case "custom-domain":
		f.fakeDomain(s, p, r, body, reply, refuse)
	case "custom-domain/check":
		if p.domain == nil {
			refuse(404, "no_custom_domain", "This site has no custom domain.")
			return true
		}
		if p.domainAfter > 0 {
			p.domainAfter--
		}
		if p.domainAfter == 0 {
			p.domain["status"], p.domain["problem"] = "active", nil
		}
		reply(200, map[string]any{"success": true, "customDomain": p.domain})
	case "custom-domain/primary":
		if p.domain == nil {
			refuse(404, "no_custom_domain", "This site has no custom domain.")
			return true
		}
		if body["primary"] == true && p.domain["status"] != "active" {
			refuse(409, "custom_domain_not_active", "Only an active custom domain can become the main address.")
			return true
		}
		p.domain["primary"] = body["primary"]
		reply(200, map[string]any{"success": true, "customDomain": p.domain, "unchanged": false})
	default:
		return false
	}
	return true
}

func (f *fakeAPI) fakeDomain(s *fakeSite, p *fakeParts, r *http.Request, body map[string]any, reply func(int, any), refuse func(int, string, string)) {
	switch r.Method {
	case http.MethodPost:
		if p.domain != nil {
			refuse(409, "custom_domain_exists", "This site already has a custom domain. Remove it first.")
			return
		}
		host := body["hostname"].(string)
		p.domain = map[string]any{"hostname": host, "status": "pending_ownership", "primary": false, "next": "Create both DNS records.",
			"problem": map[string]any{"code": "txt_missing", "message": "The TXT record isn't there."},
			"records": []any{map[string]any{"type": "TXT", "name": "_authproxy." + host, "value": "authproxy-verify=abc", "purpose": "ownership"},
				map[string]any{"type": "CNAME", "name": host, "value": "cname.example.test", "purpose": "traffic"}}}
		p.domainAfter = f.domainChecks
	case http.MethodDelete:
		if p.domain == nil {
			refuse(404, "no_custom_domain", "This site has no custom domain.")
			return
		}
		if r.URL.Query().Get("confirm") != p.domain["hostname"] {
			refuse(400, "confirmation_mismatch", "confirm must be the custom domain. Nothing was removed.")
			return
		}
		p.domain = nil
	}
	reply(200, map[string]any{"success": true, "customDomain": p.domain, "available": true})
}

func (f *fakeAPI) fakeGuardrails(s *fakeSite, p *fakeParts, r *http.Request, body map[string]any, reply func(int, any), refuse func(int, string, string)) {
	server := r.URL.Query().Get("mcpServer")
	if r.Method != http.MethodGet {
		server, _ = body["mcpServer"].(string)
	}
	attached := false
	for _, a := range s.servers {
		attached = attached || a.slug == server
	}
	if !attached {
		refuse(404, "not_found", fmt.Sprintf("MCP server %q is not attached to this site", server))
		return
	}
	stored := p.guardrails[server]
	if r.Method != http.MethodGet {
		if staleRevision(body, stored) {
			refuse(409, "tool_rules_changed_concurrently", "The rules of this server changed while this edit was being saved.")
			return
		}
		before := map[string]map[string]any{}
		for _, g := range stored {
			m := g.(map[string]any)
			before[m["id"].(string)] = m
		}
		next, kept := []any{}, map[string]bool{}
		for i, g := range asList(body["guardrails"]) {
			m := g.(map[string]any)
			id, _ := m["id"].(string)
			if id != "" && before[id] == nil {
				refuse(400, "invalid_guardrails", fmt.Sprintf("guardrails[%d].id: No guardrail of this server has this id.", i))
				return
			}
			if id == "" {
				p.guardrailID++
				m["id"] = fmt.Sprintf("gr_%d", p.guardrailID)
			}
			if m["limits"] != nil && m["mode"] == "enforce" && strings.HasPrefix(asList(m["tools"])[0].(string), "unknown") {
				refuse(422, "guardrail_tools_unknown", "It would refuse every call: nobody has accepted the arguments of its tools yet. Nothing was changed.")
				return
			}
			if old := before[id]; old != nil && old["mode"] == "enforce" && fakeRevision(old) == fakeRevision(m) {
				kept[id] = true
			}
			next = append(next, m)
		}
		for id, old := range before {
			if old["mode"] == "enforce" && !kept[id] && body["confirm"] != s.slug {
				refuse(400, "confirmation_mismatch", "This change removes, changes or moves to trial a guardrail that is enforced.")
				return
			}
		}
		stored = next
		p.guardrails[server] = next
	}
	views := []any{}
	for _, g := range stored {
		v := map[string]any{"last7Days": map[string]any{"atLeast": 0, "reasons": []any{}}}
		for k, x := range g.(map[string]any) {
			v[k] = x
		}
		views = append(views, v)
	}
	warnings := []any{}
	if r.Method != http.MethodGet && len(views) > 0 {
		warnings = append(warnings, map[string]any{"path": "guardrails", "message": "The server's tools could not be listed."})
	}
	reply(200, map[string]any{"success": true, "mcpServer": server, "revision": fakeRevision(p.guardrails[server]), "available": true, "readable": true,
		"guardrails": views, "warnings": warnings})
}
