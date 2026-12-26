package provider

import (
	"encoding/json"
	"fmt"
	"slices"
	"sort"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// Tool rules of one MCP server attachment (ADR-046 §5, sites_update_mcp_tool_rules, keyed by the attachment): the whole
// list in one write after the attach. AuthProxy shows a rule's defaults (kinds ["tool"], empty lists); the provider
// compares in that form and keeps the configuration's spelling when they agree.

var (
	toolRuleAttrTypes = map[string]attr.Type{
		"kinds":    types.SetType{ElemType: types.StringType},
		"tools":    types.ListType{ElemType: types.StringType},
		"except":   types.ListType{ElemType: types.StringType},
		"uris":     types.ListType{ElemType: types.StringType},
		"policies": types.SetType{ElemType: types.StringType},
		"confirm":  types.StringType,
	}
	toolRuleObjectType = types.ObjectType{AttrTypes: toolRuleAttrTypes}
)

func toolRulesSchema() schema.ListNestedAttribute {
	names := func(desc string, max int, rule stringRule) schema.ListAttribute {
		return schema.ListAttribute{ElementType: types.StringType, Optional: true,
			Validators: []validator.List{eachString{rule: rule, min: 1, max: max, unique: true}}, MarkdownDescription: desc}
	}
	return schema.ListNestedAttribute{Optional: true,
		MarkdownDescription: "Who may see and call which tools of this server on this (mcp) site: a tool covered by several " +
			"rules must be allowed by every one; a tool no rule covers isn't restricted. The whole list (20 at most); not set: " +
			"none. Test it with the dashboard's simulator.",
		NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
			"kinds": schema.SetAttribute{ElementType: types.StringType, Optional: true,
				Validators:          []validator.Set{eachString{rule: oneOf("tool", "prompt", "resource", "event", "*"), min: 1, max: 5}},
				MarkdownDescription: "What the rule covers: `tool`, `prompt`, `resource`, `event` (its names go in `tools`) or `*` (not set: `tool`)."},
			"tools": names("Tool names: exact, `prefix*` (one trailing *) or `*`; the upstream's bare names, case-sensitive.", 100,
				trimmedText(1, 256)),
			"except": names("Names taken out of `tools` (same patterns).", 100, trimmedText(1, 256)),
			"uris":   names("Resource URI prefixes (`kinds` must include `resource`).", 100, trimmedText(1, 1024)),
			"confirm": schema.StringAttribute{Optional: true, Validators: []validator.String{oneOf("caller")},
				MarkdownDescription: "`caller`: nothing runs until the signed-in person whose agent calls has confirmed that exact " +
					"call in a browser. Tools only; a service account can't confirm, so its calls are refused."},
			"policies": schema.SetAttribute{ElementType: types.StringType, Optional: true,
				Validators:          []validator.Set{eachString{rule: slugValue(), min: 1, max: 32}},
				MarkdownDescription: "Access policy slugs; within the rule, deny wins and the default is deny. Required, unless the rule has `confirm`."},
		}},
	}
}

// toolRule: one rule in AuthProxy's form (the write's body and the comparison).
type toolRule struct {
	Kinds    []string `json:"kinds,omitempty"`
	Tools    []string `json:"tools,omitempty"`
	Except   []string `json:"except,omitempty"`
	URIs     []string `json:"uris,omitempty"`
	Policies []string `json:"policies,omitempty"`
	Confirm  string   `json:"confirm,omitempty"`
}

// toolRuleView: a rule as sites_get shows it (mcpServers[].toolRules).
type toolRuleView struct {
	Unknown  []string `json:"-"` // fields this provider doesn't know (a newer AuthProxy): fail closed
	Kinds    []string `json:"kinds"`
	Tools    []string `json:"tools"`
	Except   []string `json:"except"`
	URIs     []string `json:"uris"`
	Policies []struct {
		Slug string `json:"slug"`
	} `json:"policies"`
	Confirm string `json:"confirm"`
}

func (v *toolRuleView) UnmarshalJSON(raw []byte) error {
	type plain toolRuleView
	var p plain
	if err := json.Unmarshal(raw, &p); err != nil {
		return err
	}
	*v = toolRuleView(p)
	v.Unknown = unknownKeys(raw, "kinds", "tools", "except", "uris", "policies", "confirm")
	return nil
}

func unknownToolRuleField(rules []toolRuleView) string {
	for i, r := range rules {
		if len(r.Unknown) > 0 {
			return fmt.Sprintf("tool_rules[%d].%s", i, r.Unknown[0])
		}
	}
	return ""
}

// toolRulesBody: the configured rules as the write takes them (none = nil, which clears them).
func toolRulesBody(l types.List) []toolRule {
	if l.IsNull() || l.IsUnknown() || len(l.Elements()) == 0 {
		return nil
	}
	out := []toolRule{}
	for _, e := range l.Elements() {
		a := e.(types.Object).Attributes()
		r := toolRule{Policies: setStrings(a["policies"].(types.Set)), Confirm: a["confirm"].(types.String).ValueString()}
		if s := a["kinds"].(types.Set); !s.IsNull() {
			r.Kinds = setStrings(s)
		}
		for k, dst := range map[string]*[]string{"tools": &r.Tools, "except": &r.Except, "uris": &r.URIs} {
			if l := a[k].(types.List); !l.IsNull() {
				*dst = listStrings(l)
			}
		}
		out = append(out, r)
	}
	return out
}

// canonicalToolRules: AuthProxy's form of a list (kinds default to tool; empty lists dropped; sets sorted).
func canonicalToolRules(rules []toolRule) string {
	norm := []toolRule{}
	for _, r := range rules {
		c := toolRule{Confirm: r.Confirm}
		c.Kinds = append([]string(nil), r.Kinds...)
		if len(c.Kinds) == 0 {
			c.Kinds = []string{"tool"}
		}
		sort.Strings(c.Kinds)
		trim := func(v []string) []string {
			var out []string
			for _, x := range v {
				out = append(out, jsTrim(x))
			}
			return out
		}
		c.Tools, c.Except, c.URIs = trim(r.Tools), trim(r.Except), trim(r.URIs)
		c.Policies = append([]string(nil), r.Policies...)
		sort.Strings(c.Policies)
		norm = append(norm, c)
	}
	raw, _ := json.Marshal(norm)
	return string(raw)
}

func toolRulesFromView(views []toolRuleView) []toolRule {
	var out []toolRule
	for _, v := range views {
		r := toolRule{Kinds: v.Kinds, Tools: v.Tools, Except: v.Except, URIs: v.URIs, Confirm: v.Confirm}
		for _, p := range v.Policies {
			r.Policies = append(r.Policies, p.Slug)
		}
		out = append(out, r)
	}
	return out
}

// toolRulesValue: the rules AuthProxy holds as an attribute value; `prior`'s spelling when it means the same.
func toolRulesValue(views []toolRuleView, prior types.List) types.List {
	held := toolRulesFromView(views)
	if !prior.IsUnknown() && canonicalToolRules(toolRulesBody(prior)) == canonicalToolRules(held) {
		return prior
	}
	if len(held) == 0 {
		return types.ListNull(toolRuleObjectType)
	}
	elems := []attr.Value{}
	for _, r := range held {
		list := func(v []string) types.List {
			if len(v) == 0 {
				return types.ListNull(types.StringType)
			}
			return stringList(v)
		}
		policies, confirm := types.SetNull(types.StringType), types.StringNull()
		if len(r.Policies) > 0 {
			policies = stringSet(r.Policies)
		}
		if r.Confirm != "" {
			confirm = types.StringValue(r.Confirm)
		}
		elems = append(elems, types.ObjectValueMust(toolRuleAttrTypes, map[string]attr.Value{
			"kinds": stringSet(r.Kinds), "tools": list(r.Tools), "except": list(r.Except), "uris": list(r.URIs),
			"policies": policies, "confirm": confirm,
		}))
	}
	return types.ListValueMust(toolRuleObjectType, elems)
}

// validateToolRules: checkToolRules / applyToolRulesUpdate (access-rules tools.ts, tool-rules.ts) at plan time, for the
// rules a schema can't express: what each kind needs, and the distinct policies per attachment.
func validateToolRules(l types.List, diags *diag.Diagnostics) {
	if l.IsNull() || l.IsUnknown() {
		return
	}
	if n := len(l.Elements()); n > 20 {
		diags.AddAttributeError(path.Root("tool_rules"), "Too many tool rules", fmt.Sprintf("%d rules; AuthProxy takes at most 20 per attachment", n))
	}
	policies := map[string]bool{}
	policiesKnown := true
	for i, e := range l.Elements() {
		obj, ok := e.(types.Object)
		if !ok || obj.IsUnknown() {
			policiesKnown = false
			continue
		}
		a := obj.Attributes()
		at := func(k string) path.Path { return path.Root("tool_rules").AtListIndex(i).AtName(k) }
		bad := func(k, msg string) { diags.AddAttributeError(at(k), "Invalid tool rule", msg) }
		kinds := map[string]bool{"tool": true}
		if s, ok := a["kinds"].(types.Set); ok && !s.IsNull() {
			if s.IsUnknown() {
				continue
			}
			kinds = map[string]bool{}
			for _, k := range setStrings(s) {
				if k == "*" {
					kinds["tool"], kinds["prompt"], kinds["resource"], kinds["event"] = true, true, true, true
				}
				kinds[k] = true
			}
		}
		// A value known only later may still be null: it is neither given nor missing.
		given, missing := func(k string) bool { return known(a[k]) }, func(k string) bool { return a[k].IsNull() }
		named := kinds["tool"] || kinds["prompt"] || kinds["event"]
		if missing("policies") && missing("confirm") {
			bad("policies", "give the access policies that may use these tools, or confirm = \"caller\"")
		}
		if given("confirm") && (kinds["prompt"] || kinds["resource"] || kinds["event"]) {
			bad("confirm", "only tool calls can be confirmed: make the rule's kinds tool only")
		}
		tools, _ := a["tools"].(types.List)
		if given("except") && missing("tools") {
			bad("except", "an except needs a tools list to take names out of")
		}
		if given("except") && !named {
			bad("except", "except takes tool, prompt or event names out of a rule (kinds must include one of them)")
		}
		if given("uris") && !kinds["resource"] {
			bad("uris", "URIs need kinds to include resource")
		}
		if named && missing("tools") {
			bad("tools", "list the tool, prompt or event names this rule covers (exact, prefix*, or * for every one), or make kinds resource only")
		}
		if kinds["resource"] && !named && missing("uris") && !tools.IsUnknown() && !slices.Contains(listStrings(tools), "*") {
			bad("uris", "list the resource URI prefixes this rule covers (or tools = [\"*\"] for every resource)")
		}
		if p, ok := a["policies"].(types.Set); ok && known(p) {
			for _, s := range setStrings(p) {
				policies[s] = true
			}
		} else if p.IsUnknown() {
			policiesKnown = false
		}
	}
	if policiesKnown && len(policies) > 32 {
		diags.AddAttributeError(path.Root("tool_rules"), "Too many access policies",
			fmt.Sprintf("the rules reference %d different access policies; AuthProxy takes at most 32 per attachment", len(policies)))
	}
}
