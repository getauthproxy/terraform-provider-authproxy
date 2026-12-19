package provider

import (
	"context"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
)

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

// trimmedText: at most max characters, at least min, no leading or trailing whitespace.
func trimmedText(min, max int) stringRule {
	return stringRule{
		desc: "text without leading or trailing spaces",
		check: func(v string) string {
			n := utf8.RuneCountInString(v)
			switch {
			case n < min:
				return "must not be empty"
			case n > max:
				return "is too long"
			case strings.TrimSpace(v) != v:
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
