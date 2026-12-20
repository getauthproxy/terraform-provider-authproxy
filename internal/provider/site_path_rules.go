package provider

import (
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// Path rules of a web or api site (ADR-046 §4, sites_update_path_rules): the whole list in one write. AuthProxy stores
// them in a normal form (a public path without its trailing /, upper-case methods, ["GET"] for a public rule without
// methods); the provider compares in that form and keeps the configuration's spelling when they agree.

var (
	requestListAttrTypes = map[string]attr.Type{"in": types.ListType{ElemType: types.StringType}, "not_in": types.ListType{ElemType: types.StringType}}
	pathRuleAttrTypes    = map[string]attr.Type{
		"path": types.StringType, "action": types.StringType,
		"methods":  types.SetType{ElemType: types.StringType},
		"policies": types.SetType{ElemType: types.StringType},
		"ip":       types.ObjectType{AttrTypes: requestListAttrTypes},
		"country":  types.ObjectType{AttrTypes: requestListAttrTypes},
	}
	pathRuleObjectType = types.ObjectType{AttrTypes: pathRuleAttrTypes}
)

const defaultPublicRequestsPerMinute = 120

func requestListSchema(what string) schema.SingleNestedAttribute {
	list := func(desc string) schema.ListAttribute {
		return schema.ListAttribute{ElementType: types.StringType, Optional: true,
			Validators: []validator.List{eachString{rule: trimmedText(1, 64), min: 1, max: 250, unique: true}}, MarkdownDescription: desc}
	}
	return schema.SingleNestedAttribute{Optional: true,
		MarkdownDescription: "Public rules only: only from these " + what + " (`in`), or not from them (`not_in`); one of the two.",
		Attributes: map[string]schema.Attribute{
			"in":     list("Only from these " + what + "."),
			"not_in": list("Not from these " + what + "."),
		}}
}

func pathRulesSchema() schema.ListNestedAttribute {
	return schema.ListNestedAttribute{Optional: true,
		MarkdownDescription: "Web and api sites: paths that need no sign-in (`public`: health checks, webhooks) or extra access " +
			"policies (`restrict`), matched on what the backend receives (an api site's base path removed). The whole list " +
			"(50 at most); not set: none. Rules are checked by AuthProxy when written (reserved paths, `/` as a public prefix).",
		NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
			"path": schema.StringAttribute{Required: true, Validators: []validator.String{trimmedText(1, 600)},
				MarkdownDescription: "`/health` = that path and everything under it; `=/` = exactly that path (public only)."},
			"action": schema.StringAttribute{Required: true, Validators: []validator.String{oneOf("public", "restrict")},
				MarkdownDescription: "`public` (no sign-in) or `restrict` (the policies must also allow)."},
			"methods": schema.SetAttribute{ElementType: types.StringType, Optional: true,
				Validators:          []validator.Set{eachString{rule: oneOf("GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"), min: 1, max: 6}},
				MarkdownDescription: "Public: the methods it opens (not set: `GET`; HEAD follows GET). Restrict: not set = every method."},
			"policies": schema.SetAttribute{ElementType: types.StringType, Optional: true,
				Validators:          []validator.Set{eachString{rule: slugValue(), min: 1, max: 32}},
				MarkdownDescription: "Restrict only: access policy slugs that must also allow on this path."},
			"ip":      requestListSchema("networks (CIDRs)"),
			"country": requestListSchema("countries (ISO codes)"),
		}},
	}
}

// pathRule: one rule in AuthProxy's form (the write's body and the comparison).
type pathRule struct {
	Path     string              `json:"path"`
	Action   string              `json:"action"`
	Methods  []string            `json:"methods,omitempty"`
	Policies []string            `json:"policies,omitempty"`
	IP       map[string][]string `json:"ip,omitempty"`
	Country  map[string][]string `json:"country,omitempty"`
}

// pathRuleView: a rule as sites_get shows it.
type pathRuleView struct {
	Unknown  []string `json:"-"` // fields this provider doesn't know (a newer AuthProxy): fail closed
	Path     string   `json:"path"`
	Action   string   `json:"action"`
	Methods  []string `json:"methods"`
	Policies []struct {
		Slug string `json:"slug"`
	} `json:"policies"`
	IP      *requestListView `json:"ip"`
	Country *requestListView `json:"country"`
}

type requestListView struct {
	Unknown []string `json:"-"`
	In      []string `json:"in,omitempty"`
	NotIn   []string `json:"notIn,omitempty"`
}

// unknownKeys: the keys of a JSON object that aren't in known, sorted.
func unknownKeys(raw []byte, known ...string) []string {
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil {
		return nil
	}
	var out []string
	for k := range m {
		if !slices.Contains(known, k) {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

func (v *pathRuleView) UnmarshalJSON(raw []byte) error {
	type plain pathRuleView
	var p plain
	if err := json.Unmarshal(raw, &p); err != nil {
		return err
	}
	*v = pathRuleView(p)
	v.Unknown = unknownKeys(raw, "path", "action", "methods", "policies", "ip", "country")
	return nil
}

func (v *requestListView) UnmarshalJSON(raw []byte) error {
	type plain requestListView
	var p plain
	if err := json.Unmarshal(raw, &p); err != nil {
		return err
	}
	*v = requestListView(p)
	v.Unknown = unknownKeys(raw, "in", "notIn")
	return nil
}

// unknownRuleField: the first rule field AuthProxy shows that this provider doesn't know ("" when none). Such a rule
// can't be compared or written back whole, so the provider refuses to manage it rather than drop the field.
func unknownPathRuleField(rules []pathRuleView) string {
	for i, r := range rules {
		if len(r.Unknown) > 0 {
			return fmt.Sprintf("path_rules[%d].%s", i, r.Unknown[0])
		}
		for k, l := range map[string]*requestListView{"ip": r.IP, "country": r.Country} {
			if l != nil && len(l.Unknown) > 0 {
				return fmt.Sprintf("path_rules[%d].%s.%s", i, k, l.Unknown[0])
			}
		}
	}
	return ""
}

func unknownRuleFieldError(field string) error {
	return fmt.Errorf("AuthProxy shows the rule field %s, which this provider version doesn't know: it would be dropped on "+
		"the next write. Upgrade the provider, or manage these rules in the dashboard", field)
}

func requestListFromObject(o attr.Value) map[string][]string {
	obj, ok := o.(types.Object)
	if !ok || obj.IsNull() || obj.IsUnknown() {
		return nil
	}
	out := map[string][]string{}
	if l, ok := obj.Attributes()["in"].(types.List); ok && !l.IsNull() {
		out["in"] = listStrings(l)
	}
	if l, ok := obj.Attributes()["not_in"].(types.List); ok && !l.IsNull() {
		out["notIn"] = listStrings(l)
	}
	return out
}

// pathRulesBody: the configured rules as the write takes them (nil list = none).
func pathRulesBody(l types.List) []pathRule {
	out := []pathRule{}
	if l.IsNull() || l.IsUnknown() {
		return out
	}
	for _, e := range l.Elements() {
		a := e.(types.Object).Attributes()
		r := pathRule{Path: a["path"].(types.String).ValueString(), Action: a["action"].(types.String).ValueString()}
		if s := a["methods"].(types.Set); !s.IsNull() {
			r.Methods = setStrings(s)
		}
		if s := a["policies"].(types.Set); !s.IsNull() {
			r.Policies = setStrings(s)
		}
		r.IP, r.Country = requestListFromObject(a["ip"]), requestListFromObject(a["country"])
		out = append(out, r)
	}
	return out
}

// canonicalPathRules: AuthProxy's normal form of a list, as a comparable string.
func canonicalPathRules(rules []pathRule) string {
	norm := make([]pathRule, 0, len(rules))
	for _, r := range rules {
		c := r
		c.Path = jsTrim(c.Path)
		if c.Action == "public" && len(c.Path) > 1 && strings.HasSuffix(c.Path, "/") && c.Path != "=/" {
			c.Path = strings.TrimSuffix(c.Path, "/")
		}
		c.Methods = nil
		for _, m := range r.Methods {
			c.Methods = append(c.Methods, strings.ToUpper(jsTrim(m)))
		}
		if c.Action == "public" && len(c.Methods) == 0 {
			c.Methods = []string{"GET"}
		}
		sort.Strings(c.Methods)
		c.Policies = append([]string(nil), r.Policies...)
		sort.Strings(c.Policies)
		norm = append(norm, c)
	}
	raw, _ := json.Marshal(norm)
	return string(raw)
}

func pathRulesFromView(views []pathRuleView) []pathRule {
	out := []pathRule{}
	for _, v := range views {
		r := pathRule{Path: v.Path, Action: v.Action, Methods: v.Methods}
		for _, p := range v.Policies {
			r.Policies = append(r.Policies, p.Slug)
		}
		conv := func(l *requestListView) map[string][]string {
			if l == nil {
				return nil
			}
			m := map[string][]string{}
			if l.In != nil {
				m["in"] = l.In
			}
			if l.NotIn != nil {
				m["notIn"] = l.NotIn
			}
			return m
		}
		r.IP, r.Country = conv(v.IP), conv(v.Country)
		out = append(out, r)
	}
	return out
}

// pathRulesValue: the rules AuthProxy holds as an attribute value; `prior`'s spelling when it means the same.
func pathRulesValue(views []pathRuleView, prior types.List) types.List {
	held := pathRulesFromView(views)
	if !prior.IsUnknown() && canonicalPathRules(pathRulesBody(prior)) == canonicalPathRules(held) {
		return prior
	}
	if len(held) == 0 {
		return types.ListNull(pathRuleObjectType)
	}
	elems := []attr.Value{}
	for _, r := range held {
		set := func(v []string) types.Set {
			if v == nil {
				return types.SetNull(types.StringType)
			}
			return stringSet(v)
		}
		obj := func(m map[string][]string) types.Object {
			if m == nil {
				return types.ObjectNull(requestListAttrTypes)
			}
			list := func(v []string, ok bool) types.List {
				if !ok {
					return types.ListNull(types.StringType)
				}
				return stringList(v)
			}
			in, okIn := m["in"]
			notIn, okNot := m["notIn"]
			return types.ObjectValueMust(requestListAttrTypes, map[string]attr.Value{"in": list(in, okIn), "not_in": list(notIn, okNot)})
		}
		elems = append(elems, types.ObjectValueMust(pathRuleAttrTypes, map[string]attr.Value{
			"path": types.StringValue(r.Path), "action": types.StringValue(r.Action), "methods": set(r.Methods),
			"policies": set(r.Policies), "ip": obj(r.IP), "country": obj(r.Country),
		}))
	}
	return types.ListValueMust(pathRuleObjectType, elems)
}

// validatePathRules: the static rules of checkPathRules and the write (sites.ts / path-rules.ts), at plan time.
func validatePathRules(l types.List, siteType string, typeKnown bool, backendURL types.String, diags *diag.Diagnostics) {
	if l.IsNull() || l.IsUnknown() {
		return
	}
	if typeKnown && siteType == "mcp" && len(l.Elements()) > 0 {
		diags.AddAttributeError(path.Root("path_rules"), "Path rules are for web and api sites",
			"Path rules are for web and api sites: an mcp site is answered by its MCP endpoint (use tool_rules on "+
				"authproxy_site_mcp_server). Remove path_rules, or change site_type.")
		return
	}
	if n := len(l.Elements()); n > 50 {
		diags.AddAttributeError(path.Root("path_rules"), "Too many path rules", fmt.Sprintf("%d rules; AuthProxy takes at most 50", n))
	}
	base := ""
	if typeKnown && siteType == "api" && known(backendURL) && hasPath(backendURL.ValueString()) {
		base = strings.ToLower(strings.TrimRight(urlPath(backendURL.ValueString()), "/"))
	}
	for i, e := range l.Elements() {
		obj, ok := e.(types.Object)
		if !ok || obj.IsUnknown() {
			continue
		}
		a := obj.Attributes()
		at := func(k string) path.Path { return path.Root("path_rules").AtListIndex(i).AtName(k) }
		action, _ := a["action"].(types.String)
		if action.IsUnknown() {
			continue
		}
		isSet := func(k string) bool { return !a[k].IsNull() }
		switch action.ValueString() {
		case "restrict":
			if isSet("ip") || isSet("country") {
				diags.AddAttributeError(at("ip"), "Only a public rule takes networks or countries",
					"Only a public rule takes ip or country (a restrict uses access policies).")
			}
			if !isSet("policies") {
				diags.AddAttributeError(at("policies"), "A restrict rule needs policies", "A restrict rule needs at least one access policy.")
			}
		case "public":
			if isSet("policies") {
				diags.AddAttributeError(at("policies"), "Only a restrict rule takes policies",
					"Only a restrict rule takes policies (nobody signs in on a public path).")
			}
		}
		for _, k := range []string{"ip", "country"} {
			if o, ok := a[k].(types.Object); ok && !o.IsNull() && !o.IsUnknown() {
				if o.Attributes()["in"].IsNull() == o.Attributes()["not_in"].IsNull() {
					diags.AddAttributeError(at(k), "Set in or not_in", k+": set in or not_in (one of the two).")
				}
			}
		}
		if p, ok := a["path"].(types.String); ok && known(p) && base != "" {
			v := strings.ToLower(strings.TrimPrefix(p.ValueString(), "="))
			if v == base || strings.HasPrefix(v, base+"/") {
				diags.AddAttributeError(at("path"), "Paths are relative to the backend base path",
					fmt.Sprintf("Write paths relative to the backend base path %s (the backend_url's path): %q matches only %s%s.",
						base, p.ValueString(), base, v))
			}
		}
	}
}
