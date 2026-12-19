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
		{"name", trimmedText(1, 100), []string{"CI", strings.Repeat("n", 100), strings.Repeat("é", 100)},
			[]string{"", strings.Repeat("n", 101), " CI", "CI "}},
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
