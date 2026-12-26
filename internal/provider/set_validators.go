package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// eachString checks every element of a set or list of strings with a stringRule, at plan time.
type eachString struct {
	rule   stringRule
	max    int  // most elements; 0 = no limit
	min    int  // fewest elements
	unique bool // refuse a repeated value (AuthProxy would de-duplicate it: an inconsistent result)
}

var (
	_ validator.Set  = eachString{}
	_ validator.List = eachString{}
)

func (e eachString) Description(ctx context.Context) string {
	return "each element: " + e.rule.Description(ctx)
}
func (e eachString) MarkdownDescription(ctx context.Context) string { return e.Description(ctx) }

// check counts every element, known or not (`[res.attr]` has one element at plan time even while its value is unknown),
// then checks the known ones: an unknown element is checked by the apply that knows it.
func (e eachString) check(values []types.String, addError func(string)) {
	if e.max > 0 && len(values) > e.max {
		addError(fmt.Sprintf("has %d elements; %d at most", len(values), e.max))
	}
	if len(values) < e.min {
		addError(fmt.Sprintf("needs at least %d element(s)", e.min))
	}
	seen := map[string]bool{}
	for _, v := range values {
		if v.IsNull() {
			// A null element (`[var.x]` with x null): AuthProxy would drop it, an inconsistent result after apply.
			addError("has a null element")
			continue
		}
		if v.IsUnknown() {
			continue
		}
		if msg := e.rule.check(v.ValueString()); msg != "" {
			addError(fmt.Sprintf("%q %s", v.ValueString(), msg))
		}
		if e.unique && seen[v.ValueString()] {
			addError(fmt.Sprintf("%q is listed twice", v.ValueString()))
		}
		seen[v.ValueString()] = true
	}
}

func (e eachString) ValidateSet(ctx context.Context, req validator.SetRequest, resp *validator.SetResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	var vals []types.String
	resp.Diagnostics.Append(req.ConfigValue.ElementsAs(ctx, &vals, false)...)
	e.check(vals, func(m string) { resp.Diagnostics.AddAttributeError(req.Path, "Invalid value", m) })
}

func (e eachString) ValidateList(ctx context.Context, req validator.ListRequest, resp *validator.ListResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	var vals []types.String
	resp.Diagnostics.Append(req.ConfigValue.ElementsAs(ctx, &vals, false)...)
	e.check(vals, func(m string) { resp.Diagnostics.AddAttributeError(req.Path, "Invalid value", m) })
}

// eachMapValue checks every value of a map of strings with a stringRule, and every key with another one when given.
type eachMapValue struct {
	rule stringRule
	key  stringRule
	max  int // most elements
}

var _ validator.Map = eachMapValue{}

func (e eachMapValue) Description(ctx context.Context) string {
	return "each value: " + e.rule.Description(ctx)
}
func (e eachMapValue) MarkdownDescription(ctx context.Context) string { return e.Description(ctx) }

func (e eachMapValue) ValidateMap(_ context.Context, req validator.MapRequest, resp *validator.MapResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	bad := func(m string) { resp.Diagnostics.AddAttributeError(req.Path, "Invalid value", m) }
	if n := len(req.ConfigValue.Elements()); n > e.max {
		bad(fmt.Sprintf("has %d elements; %d at most", n, e.max))
	}
	for k, x := range req.ConfigValue.Elements() {
		if e.key.check != nil {
			if msg := e.key.check(k); msg != "" {
				bad(fmt.Sprintf("%q %s", k, msg))
			}
		}
		v, ok := x.(types.String)
		if !ok || v.IsUnknown() {
			continue
		}
		if v.IsNull() {
			bad(fmt.Sprintf("%q has a null value", k))
		} else if msg := e.rule.check(v.ValueString()); msg != "" {
			bad(fmt.Sprintf("%q: %s", k, msg))
		}
	}
}
