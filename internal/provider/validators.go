package provider

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf16"

	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
)

// jsTrim trims what JavaScript's String.prototype.trim (zod's `.trim()`) trims: WhiteSpace and LineTerminator
// (ECMA-262 §12.2–12.3), which differs from Go's strings.TrimSpace: U+FEFF is trimmed, U+0085 is not.
func jsTrim(s string) string { return strings.TrimFunc(s, isJSWhitespace) }

func isJSWhitespace(r rune) bool {
	switch r {
	case '\t', '\n', '\v', '\f', '\r', ' ', 0xA0, 0xFEFF, 0x2028, 0x2029:
		return true
	}
	return unicode.Is(unicode.Zs, r)
}

// stringRule is a plan-time check matching what the API accepts and stores unchanged, so a value the server would
// normalise (trim, collapse spaces) is refused in the plan instead of failing the apply with an inconsistent result.
type stringRule struct {
	desc  string
	check func(string) string // "" when valid, else the problem
}

var _ validator.String = stringRule{}

func (r stringRule) Description(context.Context) string         { return r.desc }
func (r stringRule) MarkdownDescription(context.Context) string { return r.desc }

func (r stringRule) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	if msg := r.check(req.ConfigValue.ValueString()); msg != "" {
		resp.Diagnostics.AddAttributeError(req.Path, "Invalid value", msg)
	}
}

// utf16Len is a string's length as the API's zod `.max()` counts it (JavaScript string length: UTF-16 code units, so
// an emoji counts 2).
func utf16Len(v string) int {
	n := 0
	for _, r := range v { // range yields U+FFFD (one unit) for invalid UTF-8, never a surrogate
		n += utf16.RuneLen(r)
	}
	return n
}

// trimmedText: at most max characters, at least min, no leading or trailing whitespace.
func trimmedText(min, max int) stringRule {
	return stringRule{
		desc: "text without leading or trailing spaces",
		check: func(v string) string {
			n := utf16Len(v)
			switch {
			case n < min:
				return "must not be empty"
			case n > max:
				return "is too long"
			case jsTrim(v) != v:
				return "must not start or end with whitespace (AuthProxy trims it)"
			}
			return ""
		},
	}
}

var scopesRE = regexp.MustCompile(`^\S+( \S+)*$`)

// scopeList: space-separated scopes, one space between them, at most 200 characters.
func scopeList() stringRule {
	return stringRule{
		desc: "space-separated scopes",
		check: func(v string) string {
			if len(v) > 200 {
				return "is too long (200 characters at most)"
			}
			if !scopesRE.MatchString(v) {
				return "must be scopes separated by single spaces, e.g. \"mcp:use api:deploy\""
			}
			return ""
		},
	}
}

// slugValue: an AuthProxy slug.
func slugValue() stringRule {
	return stringRule{
		desc: "a slug",
		check: func(v string) string {
			if !slugRE.MatchString(v) {
				return "must be lowercase letters, digits and hyphens, starting and ending with a letter or digit (63 at most)"
			}
			return ""
		},
	}
}

// oidcIssuer: an https:// URL as AuthProxy stores it: no query or fragment, and no trailing slash (the server strips it,
// which would make the applied value differ from the configuration; Auth0's issuers end in one: leave it out).
func oidcIssuer() stringRule {
	return stringRule{
		desc: "an https:// issuer URL without a trailing slash",
		check: func(v string) string {
			u, err := url.Parse(v)
			switch {
			case jsTrim(v) != v || err != nil || u.Scheme != "https" || u.Host == "":
				return "must be an https:// URL"
			case u.RawQuery != "" || u.Fragment != "" || strings.ContainsAny(v, "?#"):
				return "must not contain a query string or fragment"
			case strings.HasSuffix(v, "/"):
				return "must not end with a slash (AuthProxy strips it; write " + strings.TrimRight(v, "/") + ")"
			}
			return ""
		},
	}
}

// httpsOrigin: an https:// origin with no path, query or fragment (the ID-JAG issuer override).
func httpsOrigin() stringRule {
	return stringRule{
		desc: "an https:// origin",
		check: func(v string) string {
			u, err := url.Parse(v)
			if jsTrim(v) != v || err != nil || u.Scheme != "https" || u.Host == "" || u.Path != "" ||
				u.RawQuery != "" || u.Fragment != "" || strings.ContainsAny(v, "?#") || u.User != nil {
				return "must be an https:// origin with no path, e.g. https://acme.okta.com"
			}
			// AuthProxy compares the value with its URL origin, which lower-cases the host and drops the default port.
			if origin := "https://" + strings.TrimSuffix(strings.ToLower(u.Host), ":443"); v != origin {
				return "must be written as its origin: " + origin
			}
			return ""
		},
	}
}

// secretText: 1..max characters, taken as given (secrets are not trimmed).
func secretText(max int) stringRule {
	return stringRule{desc: "a secret", check: func(v string) string {
		if v == "" || utf16Len(v) > max {
			return fmt.Sprintf("must be 1-%d characters", max)
		}
		return ""
	}}
}

var claimRE = regexp.MustCompile(`^[A-Za-z0-9_.:/-]{1,128}$`)

// claimName: an OIDC claim name, as the API accepts it.
func claimName() stringRule {
	return stringRule{
		desc: "a claim name",
		check: func(v string) string {
			if !claimRE.MatchString(v) {
				return "must be 1-128 of letters, digits and _ . : / -"
			}
			return ""
		},
	}
}

// oidcScopes: scopes separated by single spaces, including openid, at most 512 characters.
func oidcScopes() stringRule {
	return stringRule{
		desc: "OIDC scopes including openid",
		check: func(v string) string {
			if utf16Len(v) > 512 || !scopesRE.MatchString(v) {
				return "must be scopes separated by single spaces (512 characters at most)"
			}
			for _, s := range strings.Fields(v) {
				if s == "openid" {
					return ""
				}
			}
			return "must include \"openid\""
		},
	}
}

// oneOf: one of the given values.
func oneOf(values ...string) stringRule {
	return stringRule{
		desc: "one of " + strings.Join(values, ", "),
		check: func(v string) string {
			for _, ok := range values {
				if v == ok {
					return ""
				}
			}
			return "must be one of " + strings.Join(values, ", ")
		},
	}
}

// notBuiltInIdP: google, github and microsoft are reserved for the built-in providers.
func notBuiltInIdP() stringRule {
	return stringRule{
		desc: "not a built-in provider's slug",
		check: func(v string) string {
			if builtInIdPs[v] {
				return "is reserved for a built-in provider (attach the built-in to sites instead)"
			}
			return ""
		},
	}
}

// lowerTrimmed: lowercase, no surrounding whitespace, 1..max characters (AuthProxy lowercases and trims these).
func lowerTrimmed(max int) stringRule {
	return stringRule{
		desc: "lowercase text",
		check: func(v string) string {
			switch {
			case v == "" || len(v) > max:
				return fmt.Sprintf("must be 1-%d characters", max)
			case jsTrim(v) != v:
				return "must not start or end with whitespace (AuthProxy trims it)"
			case strings.ToLower(v) != v:
				return "must be lowercase (AuthProxy lowercases it)"
			}
			return ""
		},
	}
}

// matches: the whole value matches re.
func matches(re *regexp.Regexp, what string) stringRule {
	return stringRule{desc: what, check: func(v string) string {
		if !re.MatchString(v) {
			return "must be " + what
		}
		return ""
	}}
}

var noControlRE = regexp.MustCompile(`^[^\x00-\x1f\x7f]+$`)

// claimSegment: one segment of a claim path: 1-256 characters (UTF-16, as the API counts), no control characters.
func claimSegment() stringRule {
	return stringRule{desc: "1-256 characters without control characters", check: func(v string) string {
		if n := utf16Len(v); n < 1 || n > 256 || !noControlRE.MatchString(v) {
			return "must be 1-256 characters without control characters"
		}
		return ""
	}}
}

// ruleString: a string inside an access rule, as the access-rules validator takes it: 1-256 UTF-8 bytes (not
// characters), no control characters, and with trimmed, no leading or trailing whitespace (groups, claim path
// segments; claim values are compared as given).
func ruleString(trimmed bool) stringRule {
	return stringRule{desc: "1-256 bytes without control characters", check: func(v string) string {
		switch {
		case jsTrim(v) == "":
			return "must not be empty"
		case len(v) > 256:
			return "is too long (256 bytes at most in UTF-8)"
		case !noControlRE.MatchString(v):
			return "must not contain control characters"
		case trimmed && jsTrim(v) != v:
			return "must not start or end with whitespace"
		}
		return ""
	}}
}

// httpsURL: an absolute https:// URL, without leading or trailing whitespace (AuthProxy trims it).
func httpsURL() stringRule {
	return stringRule{desc: "an https:// URL", check: func(v string) string {
		u, err := url.Parse(v)
		if jsTrim(v) != v || err != nil || u.Scheme != "https" || u.Host == "" || !strings.HasPrefix(v, "https://") {
			return "must be an https:// URL"
		}
		return ""
	}}
}

// int64Range: a whole number from min to max.
type int64Range struct{ min, max int64 }

func (v int64Range) Description(context.Context) string {
	return fmt.Sprintf("a whole number from %d to %d", v.min, v.max)
}
func (v int64Range) MarkdownDescription(ctx context.Context) string { return v.Description(ctx) }
func (v int64Range) ValidateInt64(_ context.Context, req validator.Int64Request, resp *validator.Int64Response) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	if n := req.ConfigValue.ValueInt64(); n < v.min || n > v.max {
		resp.Diagnostics.AddAttributeError(req.Path, "Invalid value", fmt.Sprintf("must be from %d to %d, got %d", v.min, v.max, n))
	}
}
