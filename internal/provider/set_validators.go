package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// eachString checks every element of a set or list of strings with a stringRule, at plan time.
type eachString struct {
	rule stringRule
	max  int // most elements; 0 = no limit
	min  int // fewest elements
}

var (
	_ validator.Set  = eachString{}
	_ validator.List = eachString{}
)

func (e eachString) Description(ctx context.Context) string {
	return "each element: " + e.rule.Description(ctx)
}
func (e eachString) MarkdownDescription(ctx context.Context) string { return e.Description(ctx) }

func (e eachString) check(elements []string, addError func(string)) {
	if e.max > 0 && len(elements) > e.max {
		addError(fmt.Sprintf("has %d elements; %d at most", len(elements), e.max))
	}
	if len(elements) < e.min {
		addError(fmt.Sprintf("needs at least %d element(s)", e.min))
	}
	for _, v := range elements {
		if msg := e.rule.check(v); msg != "" {
			addError(fmt.Sprintf("%q %s", v, msg))
		}
	}
}

func strings_(values []types.String) []string {
	out := make([]string, 0, len(values))
	for _, v := range values {
		if !v.IsUnknown() && !v.IsNull() {
			out = append(out, v.ValueString())
		}
	}
	return out
}

func (e eachString) ValidateSet(ctx context.Context, req validator.SetRequest, resp *validator.SetResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	var vals []types.String
	resp.Diagnostics.Append(req.ConfigValue.ElementsAs(ctx, &vals, false)...)
	e.check(strings_(vals), func(m string) { resp.Diagnostics.AddAttributeError(req.Path, "Invalid value", m) })
}

func (e eachString) ValidateList(ctx context.Context, req validator.ListRequest, resp *validator.ListResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	var vals []types.String
	resp.Diagnostics.Append(req.ConfigValue.ElementsAs(ctx, &vals, false)...)
	e.check(strings_(vals), func(m string) { resp.Diagnostics.AddAttributeError(req.Path, "Invalid value", m) })
}
