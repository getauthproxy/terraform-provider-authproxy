package provider

import (
	"context"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

func problem(v validator.String, value string) bool {
	resp := &validator.StringResponse{}
	v.ValidateString(context.Background(), validator.StringRequest{Path: path.Root("x"), ConfigValue: types.StringValue(value)}, resp)
	return resp.Diagnostics.HasError()
}

func TestValidatorLimits(t *testing.T) {
	cases := []struct {
		name string
		v    validator.String
		ok   []string
		bad  []string
	}{
		{"name", trimmedText(1, 100), []string{"CI", strings.Repeat("n", 100), strings.Repeat("é", 100), strings.Repeat("😀", 50)},
			[]string{"", strings.Repeat("n", 101), " CI", "CI ", strings.Repeat("😀", 51)}},
		{"display name", trimmedText(1, 60), []string{strings.Repeat("d", 60)}, []string{strings.Repeat("d", 61), strings.Repeat("😀", 31)}},
		{"secret", secretText(2048), []string{strings.Repeat("é", 2048), "x"}, []string{"", strings.Repeat("😀", 1025)}},
		{"oidc scopes", oidcScopes(), []string{"openid", "openid " + strings.Repeat("é", 505)}, []string{"email", "openid " + strings.Repeat("😀", 253)}},
		{"claim segment", claimSegment(), []string{"groups", strings.Repeat("g", 256), strings.Repeat("é", 256)},
			[]string{"", strings.Repeat("g", 257), strings.Repeat("😀", 129), "a\nb"}},
		{"rule string", ruleString(true), []string{"eng", strings.Repeat("g", 256), strings.Repeat("é", 128)},
			[]string{"", " ", strings.Repeat("g", 257), strings.Repeat("é", 129), " eng", "a\tb"}},
		{"rule value", ruleString(false), []string{"x", " padded "}, []string{"", "  ", strings.Repeat("é", 129)}},
		{"ID-JAG issuer", httpsOrigin(), []string{"https://acme.okta.com", "https://acme.okta.com:8443"},
			[]string{"https://Acme.okta.com", "https://acme.okta.com:443", "https://acme.okta.com/", "http://acme.okta.com",
				"https://acme.okta.com/oauth2", "https://u@acme.okta.com", "https://acme.okta.com?x"}},
		{"description", trimmedText(0, 500), []string{"", strings.Repeat("d", 500)},
			[]string{strings.Repeat("d", 501), "x\n"}},
		{"scopes", scopeList(), []string{"mcp:use", "mcp:use api:deploy", strings.Repeat("s", 200)},
			[]string{"", strings.Repeat("s", 201), "mcp:use  api:deploy", " mcp:use", "mcp:use\tapi"}},
		{"slug", slugValue(), []string{"a", "ci-2", strings.Repeat("a", 63)},
			[]string{"", "-a", "a-", "A", strings.Repeat("a", 64)}},
	}
	for _, c := range cases {
		for _, v := range c.ok {
			if problem(c.v, v) {
				t.Errorf("%s: %q refused", c.name, v)
			}
		}
		for _, v := range c.bad {
			if !problem(c.v, v) {
				t.Errorf("%s: %q accepted", c.name, v)
			}
		}
	}
}

func TestProfileNamesFollowTheCLI(t *testing.T) {
	for _, ok := range []string{"default", "work", "ci-staging", "a_1"} {
		if !validProfile(ok) {
			t.Errorf("%q refused", ok)
		}
	}
	for _, bad := range []string{"true", "false", "", "Work", "-x", "a b", strings.Repeat("x", 33)} {
		if validProfile(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestJSTrimMatchesJavaScript(t *testing.T) {
	for in, want := range map[string]string{
		"\uFEFFAcme\uFEFF": "Acme", "\u00A0a\u2028": "a", "\u3000a\t\n": "a", "a\u0085": "a\u0085", "\u200Ba": "\u200Ba",
	} {
		if got := jsTrim(in); got != want {
			t.Errorf("jsTrim(%q) = %q, want %q", in, got, want)
		}
	}
	if msg := trimmedText(1, 80).check("\uFEFFAcme"); msg == "" {
		t.Error("a leading U+FEFF is refused (AuthProxy would trim it)")
	}
	if msg := trimmedText(1, 80).check("Acme\u0085"); msg != "" {
		t.Errorf("a trailing U+0085 is kept by AuthProxy, so it is accepted: %s", msg)
	}
}
