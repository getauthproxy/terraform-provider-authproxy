package provider

// The fake API's mcp_servers_* (createMcpServerWithReveal / updateMcpServer in the dashboard's
// src/lib/server/mcp-servers.ts), for the fields authproxy_mcp_server manages: omitted keeps, null clears, a credential
// and identity never follow a URL to another host, the smart identity default on create.

import (
	"encoding/json"
	"net/http"
	"strings"
)

const tunnelSentinel = "https://tunnel.authproxy.internal"

type fakeMCPServer struct {
	id, slug, name, kind, url, authType string
	description, requiredScope          any
	token                               string // the stored credential ("" = none)
	authConfig                          map[string]any
	identityHeaders                     bool
	jwt                                 map[string]any // nil = no signed JWT; else its stored config
	timeoutMs, toolFilter, spec         any
	enabled                             bool
	tunnel                              map[string]any // nil = never had one; {localUrlHint}
}

func (s *fakeMCPServer) view() map[string]any {
	auth := map[string]any{"type": s.authType}
	switch s.authType {
	case "shared_secret":
		h, _ := s.authConfig["headerName"].(string)
		if h == "" {
			h = defaultSecretHeader
		}
		auth["headerName"] = h
	case "api_key":
		auth["in"], auth["name"] = s.authConfig["in"], s.authConfig["name"]
	case "token_exchange":
		auth["tokenExchange"] = s.authConfig
	case "connection":
		c := map[string]any{"provider": s.authConfig["provider"], "providerName": s.authConfig["provider"],
			"headerName": defaultConnectionHdr, "scheme": "Bearer", "requiredScopes": []any{}, "recipientHost": hostOfURL(s.url), "providerAllowedHosts": []any{}}
		for _, k := range []string{"headerName", "scheme", "requiredScopes"} {
			if v, ok := s.authConfig[k]; ok {
				c[k] = v
			}
		}
		auth["connection"] = c
	}
	var jwt any
	if s.jwt != nil {
		j := map[string]any{"headerName": defaultAssertionHeader, "audience": s.url, "audienceIsDefault": true, "ttlSeconds": 120}
		if h, ok := s.jwt["headerName"]; ok {
			j["headerName"] = h
		}
		if a, ok := s.jwt["audience"]; ok {
			j["audience"], j["audienceIsDefault"] = a, false
		}
		if t, ok := s.jwt["ttlSeconds"]; ok {
			j["ttlSeconds"] = t
		}
		jwt = j
	}
	v := map[string]any{"id": s.id, "slug": s.slug, "name": s.name, "description": s.description, "kind": s.kind, "url": s.url,
		"auth": auth, "hasToken": s.token != "", "identity": map[string]any{"headers": s.identityHeaders, "signedJwt": jwt, "recipientHost": hostOfURL(s.url)},
		"timeoutMs": s.timeoutMs, "toolFilter": s.toolFilter, "requiredScope": s.requiredScope, "enabled": s.enabled,
		"attachedSites": []any{}, "tunnel": nil}
	if s.tunnel != nil {
		v["tunnel"] = map[string]any{"active": strings.HasPrefix(s.url, tunnelSentinel), "status": "never_connected",
			"path": strings.TrimPrefix(s.url, tunnelSentinel), "localUrlHint": s.tunnel["localUrlHint"]}
	}
	if s.kind == "openapi" {
		src := map[string]any{"source": "inline", "sourceUrl": nil, "toolCount": 1}
		if sp, _ := s.spec.(map[string]any); sp["url"] != nil {
			src["source"], src["sourceUrl"] = "url", sp["url"]
		}
		v["openapi"] = src
	}
	return v
}

func hostOfURL(u string) string {
	o := originOf(u)
	if i := strings.Index(o, "://"); i >= 0 {
		return o[i+3:]
	}
	return ""
}

// tunnelURL: the sentinel and the base path (a trailing "/" dropped), as upstreamTunnelUrl.
func tunnelURL(path string) string { return tunnelSentinel + strings.TrimRight(path, "/") }

// planFakeAuth mirrors planServerAuth: the auth columns for a write; "" when fine, else the refusal.
func (s *fakeMCPServer) planAuth(body map[string]any, current *fakeMCPServer) string {
	authType, _ := body["authType"].(string)
	if authType == "" {
		authType = current.authType
	}
	token, _ := body["token"].(string)
	switch authType {
	case "none":
		s.token, s.authConfig = "", nil
	case "connection":
		c, ok := body["connection"].(map[string]any)
		if !ok {
			if current.authType != "connection" {
				return "Choose the connection provider (connection.provider)"
			}
			c = current.authConfig
		}
		if token != "" {
			return "A connection server stores no token: each user's own is sent"
		}
		s.token, s.authConfig = "", c
	case "token_exchange":
		te, ok := body["tokenExchange"].(map[string]any)
		if !ok {
			if current.authType != "token_exchange" {
				return "Token exchange settings are required"
			}
			te = current.authConfig
		}
		s.token, s.authConfig = "", te
	case "shared_secret":
		cfg := map[string]any{}
		if current.authType == "shared_secret" {
			cfg = current.authConfig
		}
		if h, ok := body["secretHeaderName"].(string); ok && h != "" {
			cfg = map[string]any{"headerName": h}
			if strings.EqualFold(h, defaultSecretHeader) {
				cfg = map[string]any{}
			}
		}
		s.authConfig = cfg
		switch {
		case token != "":
			s.token = token
		case current.authType == "shared_secret" && current.token != "":
			s.token = current.token
		default:
			s.token = "minted"
		}
	case "bearer", "api_key":
		s.authConfig = nil
		if authType == "api_key" {
			cfg := map[string]any{}
			if current.authType == "api_key" {
				cfg = map[string]any{"in": current.authConfig["in"], "name": current.authConfig["name"]}
			}
			if v, ok := body["apiKeyIn"].(string); ok && v != "" {
				cfg["in"] = v
			}
			if v, ok := body["apiKeyName"].(string); ok && v != "" {
				cfg["name"] = v
			}
			if cfg["in"] == nil || cfg["name"] == nil {
				return "An API key needs apiKeyIn (header or query) and apiKeyName"
			}
			if cfg["in"] == "query" && s.kind != "openapi" {
				return "A query-string key is only supported for OpenAPI entries"
			}
			s.authConfig = cfg
		}
		reusable := current.authType != "shared_secret" && current.authType != "connection" && current.token != ""
		switch {
		case token != "":
			s.token = token
		case reusable:
			s.token = current.token
		default:
			return "A token or key is required for this auth type"
		}
	}
	s.authType = authType
	return ""
}

// planFakeIdentity mirrors planIdentity (the smart default only on create, when neither field was given).
func (s *fakeMCPServer) planIdentity(body map[string]any, creating bool) {
	_, hGiven := body["identityHeaders"]
	ia, aGiven := body["identityAssertion"].(map[string]any)
	if creating && !hGiven && !aGiven {
		smart := strings.HasPrefix(s.url, "https://") && s.authType != "connection"
		s.identityHeaders = smart
		s.jwt = nil
		if smart {
			s.jwt = map[string]any{}
		}
		return
	}
	if hGiven {
		s.identityHeaders = body["identityHeaders"] == true
	}
	if aGiven {
		if ia["method"] != "signed_jwt" {
			s.jwt = nil
		} else if cfg, ok := ia["config"].(map[string]any); ok {
			s.jwt = cfg
		} else if s.jwt == nil {
			s.jwt = map[string]any{}
		}
	}
}

func (f *fakeAPI) mcpServers(w http.ResponseWriter, r *http.Request, parts []string, body map[string]any) {
	reply := func(status int, v any) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	refuse := func(msg string) { reply(400, map[string]any{"message": msg}) }
	switch {
	case len(parts) == 3 && r.Method == http.MethodGet:
		list := []any{}
		for _, s := range f.servers {
			list = append(list, s.view())
		}
		reply(200, map[string]any{"mcpServers": list})
	case len(parts) == 3 && r.Method == http.MethodPost:
		slug, _ := body["slug"].(string)
		if slug == "" {
			slug = strings.ToLower(strings.ReplaceAll(body["name"].(string), " ", "-"))
		}
		s := &fakeMCPServer{id: "mcp_" + slug, slug: slug, name: body["name"].(string), kind: "mcp", enabled: body["enabled"] != false}
		if k, _ := body["kind"].(string); k != "" {
			s.kind = k
		}
		if d, _ := body["description"].(string); d != "" {
			s.description = d
		}
		u, _ := body["url"].(string)
		t, tunnel := body["tunnel"].(map[string]any)
		switch {
		case tunnel && u != "":
			refuse("Give a url or tunnel, not both")
			return
		case s.kind == "mcp" && body["spec"] != nil:
			refuse(`A spec is only for kind "openapi"`)
			return
		case s.kind == "openapi" && body["spec"] == nil:
			refuse("An OpenAPI spec (url or document) is required")
			return
		case s.kind == "openapi" && u == "" && !tunnel && body["authType"] != nil && body["authType"] != "none":
			refuse("Give the API base URL in url when a token or key is set (it is not taken from the spec)")
			return
		case tunnel:
			p, _ := t["path"].(string)
			s.url, s.tunnel = tunnelURL(p), map[string]any{"localUrlHint": t["localUrlHint"]}
		case u != "":
			s.url = u
		case s.kind == "openapi":
			s.url = "https://api.example.com" // the test spec's first server
		default:
			refuse("URL is required")
			return
		}
		s.spec = body["spec"]
		if msg := s.planAuth(body, &fakeMCPServer{authType: "none"}); msg != "" {
			refuse(msg)
			return
		}
		s.planIdentity(body, true)
		s.timeoutMs, s.toolFilter = body["timeoutMs"], body["toolFilter"]
		if rs, _ := body["requiredScope"].(string); rs != "" {
			s.requiredScope = rs
		}
		f.servers[slug] = s
		out := map[string]any{"success": true, "mcpServer": s.view()}
		if s.token == "minted" {
			out["revealedCredential"] = "minted"
		}
		reply(200, out)
	case len(parts) == 4:
		cur, ok := f.servers[parts[3]]
		if !ok {
			reply(404, map[string]any{"message": "MCP server not found", "code": "not_found"})
			return
		}
		switch r.Method {
		case http.MethodGet:
			reply(200, map[string]any{"mcpServer": cur.view()})
		case http.MethodPatch:
			next := *cur
			u, _ := body["url"].(string)
			t, tunnel := body["tunnel"].(map[string]any)
			wasTunnel := strings.HasPrefix(cur.url, tunnelSentinel)
			switch {
			case tunnel && t["disable"] == true:
				if !wasTunnel {
					refuse("This MCP server doesn't use AuthProxy Tunnel")
					return
				}
				if u == "" {
					refuse("Switching back from the tunnel needs the public url")
					return
				}
			case tunnel:
				if u != "" {
					refuse("Give a url or tunnel, not both (tunnel.disable with url switches back)")
					return
				}
				p, hasPath := t["path"].(string)
				if !hasPath {
					p = strings.TrimPrefix(cur.url, tunnelSentinel)
				}
				next.url = tunnelURL(p)
				hint := map[string]any{"localUrlHint": nil}
				if cur.tunnel != nil {
					hint["localUrlHint"] = cur.tunnel["localUrlHint"]
				}
				if h, given := t["localUrlHint"]; given {
					hint["localUrlHint"] = h
				}
				next.tunnel = hint
			}
			if u != "" {
				next.url = u
			}
			for k, v := range body {
				switch k {
				case "name":
					next.name = v.(string)
				case "description":
					if v == "" {
						v = nil
					}
					next.description = v
				case "enabled":
					next.enabled = v == true
				case "timeoutMs":
					next.timeoutMs = v
				case "toolFilter":
					next.toolFilter = v
				case "requiredScope":
					if v != nil && v != "" {
						next.requiredScope = v
					} else if v == nil {
						next.requiredScope = nil
					}
				case "spec":
					next.spec = v
				}
			}
			finalAuth, _ := body["authType"].(string)
			if finalAuth == "" {
				finalAuth = cur.authType
			}
			moved := next.url != cur.url && originOf(next.url) != originOf(cur.url)
			token, _ := body["token"].(string)
			mints := finalAuth == "shared_secret" && cur.authType != "shared_secret"
			// assertCredentialFollowsUrl, the identity rule and the token-exchange rule of updateMcpServer.
			if next.url != cur.url && finalAuth != "none" && finalAuth != "token_exchange" && finalAuth != "connection" && !mints &&
				token == "" && cur.token != "" && cur.authType != "none" && cur.authType != "connection" && moved {
				refuse("Re-enter the token or key when you change the URL's host, so it is never sent to a host it was not entered for")
				return
			}
			_, hGiven := body["identityHeaders"]
			_, aGiven := body["identityAssertion"]
			if moved && (cur.identityHeaders || cur.jwt != nil) && !hGiven && !aGiven {
				refuse("Moving the server to " + hostOfURL(next.url) + " sends it the user's identity: re-send identityHeaders and identityAssertion with the new URL")
				return
			}
			if moved && finalAuth == "token_exchange" && body["tokenExchange"] == nil {
				refuse("Re-save the token exchange settings when you change the URL's host")
				return
			}
			if msg := next.planAuth(body, cur); msg != "" {
				refuse(msg)
				return
			}
			next.planIdentity(body, false)
			f.servers[parts[3]] = &next
			reply(200, map[string]any{"success": true, "mcpServer": next.view(), "affectedSites": []any{}})
		case http.MethodDelete:
			if r.URL.Query().Get("confirm") != parts[3] {
				reply(400, map[string]any{"message": "confirm doesn't name the target", "code": "confirmation_mismatch"})
				return
			}
			if f.inUse[parts[3]] {
				reply(409, map[string]any{"message": "Still attached to 1 site (blog): detach it first", "code": "in_use"})
				return
			}
			delete(f.servers, parts[3])
			reply(200, map[string]any{"success": true})
		}
	}
}
