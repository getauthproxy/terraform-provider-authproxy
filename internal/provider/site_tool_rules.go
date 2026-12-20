package provider

import (
	"encoding/json"
	"sort"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/attr"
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
				Validators:          []validator.Set{eachString{rule: oneOf("tool", "prompt", "resource", "*"), min: 1, max: 4}},
				MarkdownDescription: "What the rule covers: `tool`, `prompt`, `resource` or `*` (not set: `tool`)."},
			"tools": names("Tool names: exact, `prefix*` (one trailing *) or `*`; the upstream's bare names, case-sensitive.", 100,
				trimmedText(1, 256)),
			"except": names("Names taken out of `tools` (same patterns).", 100, trimmedText(1, 256)),
			"uris":   names("Resource URI prefixes (`kinds` must include `resource`).", 100, trimmedText(1, 1024)),
			"policies": schema.SetAttribute{ElementType: types.StringType, Required: true,
				Validators:          []validator.Set{eachString{rule: slugValue(), min: 1, max: 32}},
				MarkdownDescription: "Access policy slugs; within the rule, deny wins and the default is deny."},
		}},
	}
}

// toolRule: one rule in AuthProxy's form (the write's body and the comparison).
type toolRule struct {
	Kinds    []string `json:"kinds,omitempty"`
	Tools    []string `json:"tools,omitempty"`
	Except   []string `json:"except,omitempty"`
	URIs     []string `json:"uris,omitempty"`
	Policies []string `json:"policies"`
}

// toolRuleView: a rule as sites_get shows it (mcpServers[].toolRules).
type toolRuleView struct {
	Kinds    []string `json:"kinds"`
	Tools    []string `json:"tools"`
	Except   []string `json:"except"`
	URIs     []string `json:"uris"`
	Policies []struct {
		Slug string `json:"slug"`
	} `json:"policies"`
}

// toolRulesBody: the configured rules as the write takes them (none = nil, which clears them).
func toolRulesBody(l types.List) []toolRule {
	if l.IsNull() || l.IsUnknown() || len(l.Elements()) == 0 {
		return nil
	}
	out := []toolRule{}
	for _, e := range l.Elements() {
		a := e.(types.Object).Attributes()
		r := toolRule{Policies: setStrings(a["policies"].(types.Set))}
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
		c := toolRule{}
		c.Kinds = append([]string(nil), r.Kinds...)
		if len(c.Kinds) == 0 {
			c.Kinds = []string{"tool"}
		}
		sort.Strings(c.Kinds)
		trim := func(v []string) []string {
			var out []string
			for _, x := range v {
				out = append(out, strings.TrimSpace(x))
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
		r := toolRule{Kinds: v.Kinds, Tools: v.Tools, Except: v.Except, URIs: v.URIs}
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
		elems = append(elems, types.ObjectValueMust(toolRuleAttrTypes, map[string]attr.Value{
			"kinds": stringSet(r.Kinds), "tools": list(r.Tools), "except": list(r.Except), "uris": list(r.URIs),
			"policies": stringSet(r.Policies),
		}))
	}
	return types.ListValueMust(toolRuleObjectType, elems)
}
