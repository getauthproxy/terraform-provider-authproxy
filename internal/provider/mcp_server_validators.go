package provider

import (
	"net/url"
	"regexp"
	"strings"
)

// Plan-time checks of authproxy_mcp_server's fields, matching what the dashboard's schemas accept and store unchanged
// (packages/dashboard/src/lib/schemas/mcp-server.ts, token-exchange.ts, connection-target.ts).

var headerToken = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+.^_`|~-]+$")

// Header names an outbound credential or token may never use (ADR-033 §9, `headerNameAllowed` in token-exchange.ts).
var (
	headerDenyExact = map[string]bool{"host": true, "cookie": true, "set-cookie": true, "connection": true, "keep-alive": true,
		"proxy-authorization": true, "proxy-authenticate": true, "te": true, "trailer": true, "transfer-encoding": true,
		"upgrade": true, "forwarded": true, "origin": true, "referer": true, "expect": true}
	headerDenyPrefix = []string{"x-auth-", "x-authproxy-", "content-", "x-forwarded-", "cf-", "x-real-ip", "mcp-"}
)

func headerNameAllowed(name string) bool {
	n := strings.ToLower(name)
	if headerDenyExact[n] {
		return false
	}
	for _, p := range headerDenyPrefix {
		if strings.HasPrefix(n, p) {
			return false
		}
	}
	return true
}

// tokenHeaderName: an HTTP header name (1-128 token characters) outside the ADR-033 denylist; the token exchange's and
// a connection's header.
func tokenHeaderName() stringRule {
	return stringRule{desc: "an HTTP header name outside the reserved ones", check: func(v string) string {
		switch {
		case v == "" || len(v) > 128 || !headerToken.MatchString(v):
			return "must be an HTTP header name (1-128 letters, digits and !#$%&'*+.^_`|~-)"
		case !headerNameAllowed(v):
			return "is reserved (routing, cookies, content, identity or AuthProxy headers)"
		}
		return ""
	}}
}

// stepHeaderName: the header of one outbound step (ADR-045 §3.3, `stepHeaderNameSchema`): a header name outside the
// denylist, or the step's own default (`X-AuthProxy-Secret`, `X-AuthProxy-Assertion`) exactly as AuthProxy writes it.
// `_` and `-` are compared as one, as AuthProxy does.
func stepHeaderName(defaultName string) stringRule {
	return stringRule{desc: "an HTTP header name outside the reserved ones, or " + defaultName, check: func(v string) string {
		if v == "" || len(v) > 128 || !headerToken.MatchString(v) {
			return "must be an HTTP header name (1-128 letters, digits and !#$%&'*+.^_`|~-)"
		}
		canonical := strings.ReplaceAll(strings.ToLower(v), "_", "-")
		if canonical == strings.ToLower(defaultName) {
			if v != defaultName {
				return "write the default as " + defaultName + " (AuthProxy stores and shows that spelling)"
			}
			return ""
		}
		if !headerNameAllowed(strings.ReplaceAll(v, "_", "-")) {
			return "is reserved (routing, cookies, content, identity or AuthProxy headers)"
		}
		return ""
	}}
}

// apiKeyName: a header or query-parameter name (RFC 9110 token characters, 128 at most).
func apiKeyName() stringRule {
	return stringRule{desc: "a header or query parameter name", check: func(v string) string {
		if v == "" || len(v) > 128 || !headerToken.MatchString(v) {
			return "must be a header or query parameter name (1-128 letters, digits and !#$%&'*+.^_`|~-)"
		}
		return ""
	}}
}

// upstreamURL: an absolute http(s) URL of at most 2048 characters, without surrounding whitespace (AuthProxy trims it).
func upstreamURL() stringRule {
	return stringRule{desc: "an http(s) URL", check: func(v string) string {
		u, err := url.Parse(v)
		switch {
		case strings.TrimSpace(v) != v:
			return "must not start or end with whitespace (AuthProxy trims it)"
		case len(v) > 2048:
			return "is too long (2048 characters at most)"
		case err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "":
			return "must be an absolute http:// or https:// URL"
		}
		return ""
	}}
}

// absoluteURI: an absolute URI (`https://api.example.com`, `urn:acme:api`), 512 characters at most.
func absoluteURI() stringRule {
	return stringRule{desc: "an absolute URI", check: func(v string) string {
		u, err := url.Parse(v)
		switch {
		case strings.TrimSpace(v) != v:
			return "must not start or end with whitespace (AuthProxy trims it)"
		case len(v) > 512:
			return "is too long (512 characters at most)"
		case err != nil || u.Scheme == "":
			return "must be an absolute URI (e.g. https://api.example.com or urn:acme:api)"
		}
		return ""
	}}
}

// tunnelPath: the base path on the private server (ADR-055, `upstreamTunnelPathRefusal`), or "" for none. No trailing
// slash: AuthProxy drops it, so the stored path would differ.
func tunnelPath() stringRule {
	return stringRule{desc: "a base path such as /mcp, or empty", check: func(v string) string {
		switch {
		case v == "":
			return ""
		case len(v) > 256:
			return "must be at most 256 characters"
		case !strings.HasPrefix(v, "/"):
			return `must start with "/", e.g. /mcp`
		case strings.HasSuffix(v, "/"):
			return `must not end with "/" (AuthProxy drops it); use "" for no path`
		case !regexp.MustCompile(`^[A-Za-z0-9._~\-/]+$`).MatchString(v):
			return "may contain letters, digits and . _ ~ - / only (no query string or fragment)"
		case strings.Contains(v, "//"):
			return `must not contain "//"`
		}
		for _, seg := range strings.Split(v, "/") {
			if seg == "." || seg == ".." {
				return `must not contain "." or ".." segments`
			}
		}
		return ""
	}}
}

// localURLHint: the private server's address printed in the connector's run command (`localUrlHintRefusal`).
func localURLHint() stringRule {
	return stringRule{desc: "an http(s) URL with a plain host", check: func(v string) string {
		u, err := url.Parse(v)
		switch {
		case strings.TrimSpace(v) != v:
			return "must not start or end with whitespace (AuthProxy trims it)"
		case len(v) > 2048:
			return "must be at most 2048 characters"
		case err != nil || u.Host == "":
			return "must be a URL, e.g. http://localhost:3000"
		case u.Scheme != "http" && u.Scheme != "https":
			return "must use http:// or https://"
		case u.User != nil:
			return "must not contain a user name or password"
		case !shellSafeHost(u.Hostname()):
			return "must use a plain host name or IP address"
		}
		return ""
	}}
}

// shellSafeHost mirrors the connector's SAFE_HOST_RE (packages/tunnel/src/commands.ts) on the URL's host name, which a
// JavaScript URL lower-cases; Go's Hostname() drops an IPv6 literal's brackets.
var safeLabels = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$`)
var safeIPv6 = regexp.MustCompile(`^[0-9a-f:.]+$`)

func shellSafeHost(host string) bool {
	h := strings.ToLower(host)
	if strings.Contains(h, ":") { // JavaScript's hostname keeps the brackets, which count in the 253
		return len(h)+2 <= 253 && safeIPv6.MatchString(h)
	}
	if len(h) > 253 {
		return false
	}
	return safeLabels.MatchString(h)
}

// oauthScope: one OAuth scope (visible ASCII without spaces, quotes or backslashes, RFC 6749 §3.3).
func oauthScope() stringRule {
	return stringRule{desc: "an OAuth scope", check: func(v string) string {
		if v == "" || len(v) > 256 {
			return "must be 1-256 characters"
		}
		for _, r := range v {
			if r < 0x21 || r > 0x7e || r == '"' || r == '\\' {
				return "must be visible ASCII without spaces, quotes or backslashes"
			}
		}
		return ""
	}}
}
