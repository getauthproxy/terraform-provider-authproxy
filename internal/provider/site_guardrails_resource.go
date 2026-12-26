package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/identityschema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/getauthproxy/terraform-provider-authproxy/internal/client"
)

// authproxy_site_mcp_guardrails: the guardrails of one MCP server attached to a site (ADR-082), the whole list in one write
// (sites_update_mcp_guardrails, with the `revision` it was made on). AuthProxy names each by an id and keeps its counts under
// it: the provider finds the id by the guardrail's name, which must be unique here. Accepting new arguments of a server's
// tools (sites_accept_mcp_arguments) is a person's decision and never made here.

type siteGuardrailsResource struct{ data *providerData }

func newSiteGuardrailsResource() resource.Resource { return &siteGuardrailsResource{} }

var (
	_ resource.ResourceWithConfigure      = (*siteGuardrailsResource)(nil)
	_ resource.ResourceWithImportState    = (*siteGuardrailsResource)(nil)
	_ resource.ResourceWithIdentity       = (*siteGuardrailsResource)(nil)
	_ resource.ResourceWithModifyPlan     = (*siteGuardrailsResource)(nil)
	_ resource.ResourceWithValidateConfig = (*siteGuardrailsResource)(nil)
)

type siteGuardrailsModel struct {
	ID           types.String     `tfsdk:"id"`
	Organization types.String     `tfsdk:"organization"`
	Site         types.String     `tfsdk:"site"`
	MCPServer    types.String     `tfsdk:"mcp_server"`
	Guardrails   []guardrailModel `tfsdk:"guardrails"`
}

type guardrailModel struct {
	Name      types.String          `tfsdk:"name"`
	Mode      types.String          `tfsdk:"mode"`
	Tools     types.List            `tfsdk:"tools"`
	Except    types.List            `tfsdk:"except"`
	Limits    []guardrailLimitModel `tfsdk:"limits"`
	Otherwise types.String          `tfsdk:"otherwise"`
	Refuse    types.Set             `tfsdk:"refuse"`
	Hide      types.Set             `tfsdk:"hide"`
	Also      types.Set             `tfsdk:"also"`
	Leave     types.List            `tfsdk:"leave"`
}

type guardrailLimitModel struct {
	Argument     types.String  `tfsdk:"argument"`
	Min          types.Float64 `tfsdk:"min"`
	Max          types.Float64 `tfsdk:"max"`
	AsText       types.Bool    `tfsdk:"as_text"`
	OneOf        types.List    `tfsdk:"one_of"`
	OneOfNumbers types.List    `tfsdk:"one_of_numbers"`
	Equals       types.Bool    `tfsdk:"equals"`
	IgnoreCase   types.Bool    `tfsdk:"ignore_case"`
	EmailDomains types.List    `tfsdk:"email_domains"`
	WebHosts     types.List    `tfsdk:"web_hosts"`
	Optional     types.Bool    `tfsdk:"optional"`
}

// guardrail: one in AuthProxy's form (the write's body and the read's view, its counts apart).
type guardrail struct {
	ID        string           `json:"id,omitempty"`
	Name      string           `json:"name"`
	Mode      string           `json:"mode"`
	Otherwise string           `json:"otherwise,omitempty"`
	Tools     []string         `json:"tools"`
	Except    []string         `json:"except,omitempty"`
	Limits    []guardrailLimit `json:"limits,omitempty"`
	Refuse    []string         `json:"refuse,omitempty"`
	Hide      []string         `json:"hide,omitempty"`
	Also      []string         `json:"also,omitempty"`
	Leave     []string         `json:"leave,omitempty"`
}

type guardrailLimit struct {
	Argument     string   `json:"argument"`
	Min          *float64 `json:"min,omitempty"`
	Max          *float64 `json:"max,omitempty"`
	AsText       bool     `json:"asText,omitempty"`
	OneOf        []any    `json:"oneOf,omitempty"`
	IgnoreCase   bool     `json:"ignoreCase,omitempty"`
	EmailDomains []string `json:"emailDomains,omitempty"`
	WebHosts     []string `json:"webHosts,omitempty"`
	Optional     bool     `json:"optional,omitempty"`
}

type guardrailView struct {
	guardrail
	unknown []string // fields this provider doesn't know (a newer AuthProxy): fail closed
}

func (v *guardrailView) UnmarshalJSON(raw []byte) error {
	if err := json.Unmarshal(raw, &v.guardrail); err != nil {
		return err
	}
	v.unknown = unknownKeys(raw, "id", "name", "mode", "otherwise", "tools", "except", "limits", "refuse", "hide", "also", "leave", "last7Days")
	var limits struct {
		Limits []json.RawMessage `json:"limits"`
	}
	if err := json.Unmarshal(raw, &limits); err != nil {
		return err
	}
	for _, l := range limits.Limits {
		v.unknown = append(v.unknown, unknownKeys(l, "argument", "min", "max", "asText", "oneOf", "ignoreCase", "emailDomains", "webHosts", "optional")...)
	}
	return nil
}

type guardrailsAnswer struct {
	Revision   string          `json:"revision"`
	Readable   bool            `json:"readable"`
	Guardrails []guardrailView `json:"guardrails"`
	Warnings   []struct {
		Path    string `json:"path"`
		Message string `json:"message"`
	} `json:"warnings"`
}

func (r *siteGuardrailsResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_site_mcp_guardrails"
}

func (r *siteGuardrailsResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if data := configureData(req, resp); data != nil {
		r.data = data
	}
}

func (r *siteGuardrailsResource) IdentitySchema(_ context.Context, _ resource.IdentitySchemaRequest, resp *resource.IdentitySchemaResponse) {
	resp.IdentitySchema = identityschema.Schema{Attributes: map[string]identityschema.Attribute{
		"organization": identityschema.StringAttribute{RequiredForImport: true, Description: "The organization's slug."},
		"site":         identityschema.StringAttribute{RequiredForImport: true, Description: "The site's slug."},
		"mcp_server":   identityschema.StringAttribute{RequiredForImport: true, Description: "The MCP server's (or REST API's) slug."},
	}}
}

func (r *siteGuardrailsResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	replace := []planmodifier.String{stringplanmodifier.RequiresReplace(), stringplanmodifier.UseStateForUnknown()}
	names := func(desc string, rule stringRule, min, max int) schema.ListAttribute {
		return schema.ListAttribute{ElementType: types.StringType, Optional: true, MarkdownDescription: desc,
			Validators: []validator.List{eachString{rule: rule, min: min, max: max, unique: true}}}
	}
	kinds := func(desc string, values ...string) schema.SetAttribute {
		return schema.SetAttribute{ElementType: types.StringType, Optional: true, MarkdownDescription: desc,
			Validators: []validator.Set{eachString{rule: oneOf(values...), min: 1, max: len(values)}}}
	}
	flag := func(desc string) schema.BoolAttribute {
		return schema.BoolAttribute{Optional: true, MarkdownDescription: desc}
	}
	tools := names("Tool names: exact, `prefix*`, or `*` for every tool, also those the server adds later; the server's own names.", trimmedText(1, 256), 1, 100)
	tools.Optional, tools.Required = false, true
	resp.Schema = schema.Schema{
		MarkdownDescription: "What may go through the tools of one MCP server or REST API attached to a site: limits on the arguments, " +
			"secrets refused in them, secrets hidden in the answers. The whole list for this server on this site. They don't detect " +
			"prompt injection.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{Computed: true, PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
				MarkdownDescription: "`<organization>/<site>/<mcp_server>`, also the import id."},
			"organization": schema.StringAttribute{Optional: true, Computed: true, PlanModifiers: replace, Validators: []validator.String{slugValue()},
				MarkdownDescription: "The organization's slug; the provider's `organization` when not set."},
			"site": schema.StringAttribute{Required: true, PlanModifiers: replace, Validators: []validator.String{slugValue()},
				MarkdownDescription: "The site's slug. Changing it replaces the resource."},
			"mcp_server": schema.StringAttribute{Required: true, PlanModifiers: replace, Validators: []validator.String{slugValue()},
				MarkdownDescription: "The slug of an attached MCP server or REST API; take it from the `authproxy_site_mcp_server`, so that the " +
					"server is attached first. Changing it replaces the resource."},
			"guardrails": schema.ListNestedAttribute{Required: true,
				MarkdownDescription: "The whole list (1 to 30). Each does one thing: `limits`, `refuse` or `hide`.",
				NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
					"name": schema.StringAttribute{Required: true, Validators: []validator.String{trimmedText(1, 80)},
						MarkdownDescription: "Its name, unique in the list (80 characters at most). AuthProxy keeps what it counted under it: another name is a new guardrail."},
					"mode": schema.StringAttribute{Optional: true, Computed: true, Default: stringdefault.StaticString("trial"),
						Validators: []validator.String{oneOf("trial", "enforce")},
						MarkdownDescription: "`trial` (default): nothing is blocked or hidden, only counted. `enforce`: it applies. Start with a " +
							"trial and read the counts in the dashboard."},
					"tools":  tools,
					"except": names("Names taken out of `tools` (same patterns, exact letter case).", trimmedText(1, 256), 1, 100),
					"limits": schema.ListNestedAttribute{Optional: true,
						MarkdownDescription: "What the arguments must be (1 to 10): every condition must hold. An argument nobody has accepted yet is " +
							"refused; those the server declares when the limit is made are accepted, later ones by a person in the dashboard.",
						NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
							"argument": schema.StringAttribute{Required: true, Validators: []validator.String{trimmedText(1, 512)},
								MarkdownDescription: "The argument's name, or a path: `body.amount`, `recipients[].email` (each object of a list). Exact letter case."},
							"min":            schema.Float64Attribute{Optional: true, MarkdownDescription: "A number: at least. Give it with `max`: without it, negative amounts pass."},
							"max":            schema.Float64Attribute{Optional: true, MarkdownDescription: "A number: at most."},
							"as_text":        flag("With `min` / `max`: the tool takes this number as text (`\"99.50\"`)."),
							"one_of":         names("Exactly one of these texts. In a list, every element.", ruleText(), 1, 100),
							"one_of_numbers": schema.ListAttribute{ElementType: types.Float64Type, Optional: true, MarkdownDescription: "Exactly one of these numbers."},
							"equals":         flag("Exactly this boolean."),
							"ignore_case":    flag("With `one_of`: A to Z in any letter case."),
							"email_domains":  names("One plain email address at one of these domains (`*.acme.com`: its subdomains only).", trimmedText(1, 256), 1, 100),
							"web_hosts":      names("An https address on one of these hosts, without a port or a user name.", trimmedText(1, 256), 1, 100),
							"optional":       flag("The call may leave it out; a missing argument is refused otherwise. For cc, bcc and the like."),
						}}},
					"otherwise": schema.StringAttribute{Optional: true, Validators: []validator.String{oneOf("refuse", "ask")},
						MarkdownDescription: "With `limits`, for a value outside them: `refuse` (when not set), or `ask` the signed-in person to confirm the call."},
					"refuse": kinds("Refuse a call whose arguments contain one of these: `card`, `iban`, `token`.", "card", "iban", "token"),
					"hide":   kinds("Hide these in what the tool answers: `card`, `iban`, `token`, `password`.", "card", "iban", "token", "password"),
					"also":   kinds("With `hide`: also in all of the server's `prompt`, `resource` or `event` contents.", "prompt", "resource", "event"),
					"leave":  names("With `refuse` or `hide`: field names never searched, for an order number that looks like a card (20 at most).", trimmedText(1, 128), 1, 20),
				}}},
		},
	}
}

// ruleText: any text of 1-256 characters, taken as given.
func ruleText() stringRule { return secretText(256) }

func (r *siteGuardrailsResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var list types.List
	if resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("guardrails"), &list)...); resp.Diagnostics.HasError() || list.IsUnknown() || list.IsNull() {
		return
	}
	if n := len(list.Elements()); n < 1 || n > 30 {
		resp.Diagnostics.AddAttributeError(path.Root("guardrails"), "Invalid guardrails", fmt.Sprintf("%d guardrails; 1 to 30 (none: leave the resource out)", n))
	}
	names := map[string]bool{}
	for i, e := range list.Elements() {
		obj, ok := e.(types.Object)
		if !ok || obj.IsUnknown() {
			continue
		}
		a := obj.Attributes()
		at := path.Root("guardrails").AtListIndex(i)
		bad := func(p path.Path, msg string) { resp.Diagnostics.AddAttributeError(p, "Invalid guardrail", msg) }
		if n, ok := a["name"].(types.String); ok && known(n) {
			if names[n.ValueString()] {
				bad(at.AtName("name"), fmt.Sprintf("%q is used twice", n.ValueString()))
			}
			names[n.ValueString()] = true
		}
		does, open := 0, false // open: a value that may still turn out null
		for _, k := range []string{"limits", "refuse", "hide"} {
			if known(a[k]) {
				does++
			}
			open = open || a[k].IsUnknown()
		}
		if does > 1 || (does == 0 && !open) {
			bad(at, "a guardrail does one thing: set one of limits, refuse and hide")
		}
		if known(a["otherwise"]) && a["limits"].IsNull() {
			bad(at.AtName("otherwise"), "otherwise goes with limits")
		}
		if known(a["also"]) && a["hide"].IsNull() {
			bad(at.AtName("also"), "also goes with hide")
		}
		if known(a["leave"]) && known(a["limits"]) {
			bad(at.AtName("leave"), "leave goes with refuse or hide")
		}
		limits, ok := a["limits"].(types.List)
		if !ok || !known(limits) {
			continue
		}
		if n := len(limits.Elements()); n < 1 || n > 10 {
			bad(at.AtName("limits"), fmt.Sprintf("%d conditions; 1 to 10", n))
		}
		for j, le := range limits.Elements() {
			lo, ok := le.(types.Object)
			if !ok || lo.IsUnknown() {
				continue
			}
			l, lp := lo.Attributes(), at.AtName("limits").AtListIndex(j)
			set := func(k string) bool { return known(l[k]) }
			null := func(k string) bool { return l[k].IsNull() }
			abouts, open := 0, l["min"].IsUnknown() || l["max"].IsUnknown()
			if set("min") || set("max") {
				abouts++
			}
			for _, k := range []string{"one_of", "one_of_numbers", "equals", "email_domains", "web_hosts"} {
				if set(k) {
					abouts++
				}
				open = open || l[k].IsUnknown()
			}
			if abouts > 1 || (abouts == 0 && !open) {
				bad(lp, "a condition says one thing: min and max, or one of one_of, one_of_numbers, equals, email_domains and web_hosts")
			}
			if set("as_text") && null("min") && null("max") {
				bad(lp.AtName("as_text"), "as_text goes with min and max")
			}
			if set("ignore_case") && null("one_of") {
				bad(lp.AtName("ignore_case"), "ignore_case goes with one_of")
			}
		}
	}
}

func sortedCopy(v []string) []string {
	out := slices.Clone(v)
	slices.Sort(out)
	return out
}

func boolIf(v types.Bool) bool { return !v.IsNull() && v.ValueBool() }

// guardrailsBody: the configured list in AuthProxy's form, each with the id of the stored one of its name.
func guardrailsBody(list []guardrailModel, stored []guardrailView) []guardrail {
	ids := map[string]string{}
	for _, s := range stored {
		if _, twice := ids[s.Name]; !twice {
			ids[s.Name] = s.ID
		}
	}
	opt := func(l types.List) []string {
		if l.IsNull() {
			return nil
		}
		return listStrings(l)
	}
	optSet := func(s types.Set) []string {
		if s.IsNull() {
			return nil
		}
		return setStrings(s)
	}
	out := []guardrail{}
	for _, m := range list {
		g := guardrail{ID: ids[m.Name.ValueString()], Name: m.Name.ValueString(), Mode: m.Mode.ValueString(), Tools: listStrings(m.Tools), Except: opt(m.Except),
			Refuse: optSet(m.Refuse), Hide: optSet(m.Hide), Also: optSet(m.Also), Leave: opt(m.Leave)}
		for _, l := range m.Limits {
			x := guardrailLimit{Argument: l.Argument.ValueString(), Min: l.Min.ValueFloat64Pointer(), Max: l.Max.ValueFloat64Pointer(),
				AsText: boolIf(l.AsText), IgnoreCase: boolIf(l.IgnoreCase), EmailDomains: opt(l.EmailDomains), WebHosts: opt(l.WebHosts), Optional: boolIf(l.Optional)}
			for _, s := range opt(l.OneOf) {
				x.OneOf = append(x.OneOf, s)
			}
			if !l.OneOfNumbers.IsNull() {
				for _, e := range l.OneOfNumbers.Elements() {
					x.OneOf = append(x.OneOf, e.(types.Float64).ValueFloat64())
				}
			}
			if !l.Equals.IsNull() {
				x.OneOf = append(x.OneOf, l.Equals.ValueBool())
			}
			g.Limits = append(g.Limits, x)
		}
		if g.Limits != nil {
			g.Otherwise = "refuse"
			if o := m.Otherwise.ValueString(); o != "" {
				g.Otherwise = o
			}
		}
		out = append(out, g)
	}
	return out
}

// inHeldOrder: the list with each set (refuse, hide, also) in the order AuthProxy holds it when it has the same members. AuthProxy
// compares them in order: another one reads as a changed guardrail, which asks for a confirmation and resets a trial's counts.
func inHeldOrder(list []guardrail, held []guardrailView) []guardrail {
	for i := range list {
		for _, h := range held {
			if h.ID != list[i].ID || h.ID == "" {
				continue
			}
			for _, p := range []struct {
				to   *[]string
				from []string
			}{{&list[i].Refuse, h.Refuse}, {&list[i].Hide, h.Hide}, {&list[i].Also, h.Also}} {
				if slices.Equal(sortedCopy(*p.to), sortedCopy(p.from)) {
					*p.to = p.from
				}
			}
		}
	}
	return list
}

// canonicalGuardrail: a guardrail as a comparable text, its id apart.
func canonicalGuardrail(g guardrail) string {
	g.ID = ""
	for _, l := range []*[]string{&g.Refuse, &g.Hide, &g.Also} {
		*l = sortedCopy(*l)
	}
	raw, _ := json.Marshal(g)
	return string(raw)
}

func canonicalGuardrails(list []guardrail) string {
	out := []string{}
	for _, g := range list {
		out = append(out, canonicalGuardrail(g))
	}
	return strings.Join(out, "\n")
}

func plainGuardrails(views []guardrailView) []guardrail {
	out := []guardrail{}
	for _, v := range views {
		out = append(out, v.guardrail)
	}
	return out
}

// problem: why this provider can't manage what AuthProxy holds.
func (a guardrailsAnswer) problem() error {
	if !a.Readable {
		return fmt.Errorf("AuthProxy can't read the guardrails it holds for this server, and hides its tools: replace or remove them in the dashboard first")
	}
	for _, g := range a.Guardrails {
		if len(g.unknown) > 0 {
			return fmt.Errorf("the guardrail %q has the field %s, which this provider version doesn't know: it would be dropped on the next write. "+
				"Upgrade the provider, or manage these guardrails in the dashboard", g.Name, g.unknown[0])
		}
		for _, l := range g.Limits {
			kinds := map[string]bool{}
			for _, v := range l.OneOf {
				kinds[fmt.Sprintf("%T", v)] = true
			}
			if len(kinds) > 1 || (kinds["bool"] && len(l.OneOf) > 1) {
				return fmt.Errorf("the guardrail %q accepts values of several types for %s, which Terraform can't express: manage these guardrails in the dashboard", g.Name, l.Argument)
			}
		}
	}
	return nil
}

// fromView: the list as AuthProxy holds it; prior's spelling (as_text = false for not set, …) where it means the same.
func guardrailsFromView(views []guardrailView, prior []guardrailModel) []guardrailModel {
	list := func(v []string) types.List {
		if v == nil {
			return types.ListNull(types.StringType)
		}
		return stringList(v)
	}
	set := func(v []string) types.Set {
		if v == nil {
			return types.SetNull(types.StringType)
		}
		return stringSet(v)
	}
	flag := func(v bool) types.Bool {
		if !v {
			return types.BoolNull()
		}
		return types.BoolValue(true)
	}
	before := map[string]guardrailModel{}
	for _, p := range prior {
		before[p.Name.ValueString()] = p
	}
	out := []guardrailModel{}
	for _, v := range views {
		if p, ok := before[v.Name]; ok && canonicalGuardrail(guardrailsBody([]guardrailModel{p}, nil)[0]) == canonicalGuardrail(v.guardrail) {
			out = append(out, p)
			continue
		}
		m := guardrailModel{Name: types.StringValue(v.Name), Mode: types.StringValue(v.Mode), Tools: stringList(v.Tools), Except: list(v.Except),
			Refuse: set(v.Refuse), Hide: set(v.Hide), Also: set(v.Also), Leave: list(v.Leave), Otherwise: types.StringNull()}
		if v.Otherwise == "ask" {
			m.Otherwise = types.StringValue("ask")
		}
		for _, l := range v.Limits {
			x := guardrailLimitModel{Argument: types.StringValue(l.Argument), Min: types.Float64PointerValue(l.Min), Max: types.Float64PointerValue(l.Max),
				AsText: flag(l.AsText), IgnoreCase: flag(l.IgnoreCase), Optional: flag(l.Optional), EmailDomains: list(l.EmailDomains), WebHosts: list(l.WebHosts),
				OneOf: types.ListNull(types.StringType), OneOfNumbers: types.ListNull(types.Float64Type), Equals: types.BoolNull()}
			var texts []string
			var numbers []attr.Value
			for _, e := range l.OneOf {
				switch t := e.(type) {
				case string:
					texts = append(texts, t)
				case float64:
					numbers = append(numbers, types.Float64Value(t))
				case bool:
					x.Equals = types.BoolValue(t)
				}
			}
			if texts != nil {
				x.OneOf = stringList(texts)
			}
			if numbers != nil {
				x.OneOfNumbers = types.ListValueMust(types.Float64Type, numbers)
			}
			m.Limits = append(m.Limits, x)
		}
		out = append(out, m)
	}
	return out
}

// weakened: the names of the enforced guardrails in held that planned removes, changes or moves to trial.
func weakened(held, planned []guardrail) []string {
	want := map[string]string{}
	for _, g := range planned {
		want[g.Name] = canonicalGuardrail(g)
	}
	var out []string
	for _, g := range held {
		if g.Mode == "enforce" && want[g.Name] != canonicalGuardrail(g) {
			out = append(out, g.Name)
		}
	}
	return out
}

func (r *siteGuardrailsResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	planOrganization(ctx, r.data, req, resp)
	if req.State.Raw.IsNull() || resp.Diagnostics.HasError() {
		return
	}
	var state siteGuardrailsModel
	if resp.Diagnostics.Append(req.State.Get(ctx, &state)...); resp.Diagnostics.HasError() {
		return
	}
	var planned []guardrail
	if !req.Plan.Raw.IsNull() {
		var list types.List
		if resp.Diagnostics.Append(req.Plan.GetAttribute(ctx, path.Root("guardrails"), &list)...); resp.Diagnostics.HasError() {
			return
		}
		// One that isn't known yet counts as changed: the apply would weaken it without another word.
		var sure []attr.Value
		for _, e := range list.Elements() {
			if raw, err := e.ToTerraformValue(ctx); err == nil && raw.IsFullyKnown() {
				sure = append(sure, e)
			}
		}
		var models []guardrailModel
		if len(sure) > 0 {
			if resp.Diagnostics.Append(types.ListValueMust(list.ElementType(ctx), sure).ElementsAs(ctx, &models, false)...); resp.Diagnostics.HasError() {
				return
			}
		}
		planned = guardrailsBody(models, nil)
	}
	if gone := weakened(guardrailsBody(state.Guardrails, nil), planned); len(gone) > 0 {
		resp.Diagnostics.AddWarning("Enforced guardrails change",
			fmt.Sprintf("This plan removes, changes or moves to trial guardrails that are enforced now (or may, where a value is known only after the apply): %s.", strings.Join(gone, ", ")))
	}
}

func (r *siteGuardrailsResource) path(org, site string) string {
	return client.Path("api", org, "sites", site, "mcp-servers", "guardrails")
}

// get: what AuthProxy holds; false when the site or the attachment is gone.
func (r *siteGuardrailsResource) get(ctx context.Context, org, site, server string) (guardrailsAnswer, bool, error) {
	var out guardrailsAnswer
	err := r.data.client.Do(ctx, http.MethodGet, r.path(org, site), url.Values{"mcpServer": {server}}, nil, &out)
	if client.IsNotFound(err) {
		return out, false, goneOrError(ctx, r.data.client, org, orgProbe, err)
	}
	return out, err == nil, err
}

// guardrailsError: AuthProxy's refusal, with what to do in Terraform.
func guardrailsError(err error) error {
	var e *client.APIError
	if errors.As(err, &e) && e.Code == "guardrail_tools_unknown" {
		return fmt.Errorf("%w. In Terraform: apply it with mode = \"trial\", accept the arguments in the dashboard (the site's MCP settings, Guardrails), "+
			"then set mode = \"enforce\"", err)
	}
	return err
}

func (r *siteGuardrailsResource) save(ctx context.Context, plan *siteGuardrailsModel, state *siteGuardrailsModel, diags *diag.Diagnostics) bool {
	org, site, server := plan.Organization.ValueString(), plan.Site.ValueString(), plan.MCPServer.ValueString()
	defer lockSite(org, site)() // the tool rules of the same attachment are stored beside them
	held, found, err := r.get(ctx, org, site, server)
	switch {
	case err != nil:
	case !found:
		err = fmt.Errorf("the MCP server %q isn't attached to site %q: make this resource depend on its authproxy_site_mcp_server", server, site)
	case state == nil && (len(held.Guardrails) > 0 || !held.Readable):
		diags.AddError("Already set", fmt.Sprintf("This server already has guardrails on this site, made outside Terraform or by another resource; creating these would "+
			"overwrite them. Import them to manage them here: terraform import <address> %s/%s/%s", org, site, server))
		return false
	case state != nil:
		if err = held.problem(); err == nil {
			now := canonicalGuardrails(plainGuardrails(held.Guardrails))
			if now != canonicalGuardrails(guardrailsBody(state.Guardrails, nil)) && now != canonicalGuardrails(guardrailsBody(plan.Guardrails, nil)) {
				err = changedMeanwhile([]string{"guardrails"})
			}
		}
	}
	var out guardrailsAnswer
	if err == nil {
		list := inHeldOrder(guardrailsBody(plan.Guardrails, held.Guardrails), held.Guardrails)
		body := map[string]any{"mcpServer": server, "guardrails": list}
		if held.Revision != "" {
			body["revision"] = held.Revision
		}
		if len(weakened(plainGuardrails(held.Guardrails), list)) > 0 {
			body["confirm"] = site // the plan warned (ModifyPlan)
		}
		err = r.data.client.Do(ctx, http.MethodPatch, r.path(org, site), nil, body, &out)
	}
	if err == nil {
		err = out.problem()
	}
	if err != nil {
		addError(diags, "Could not set the guardrails", guardrailsError(err))
		return false
	}
	for _, w := range out.Warnings {
		diags.AddAttributeWarning(path.Root("guardrails"), "Guardrails: "+w.Path, w.Message)
	}
	plan.Guardrails = guardrailsFromView(out.Guardrails, plan.Guardrails)
	plan.ID = types.StringValue(org + "/" + site + "/" + server)
	return true
}

func (r *siteGuardrailsResource) setIdentity(ctx context.Context, id *tfsdk.ResourceIdentity, org, site, server string) diag.Diagnostics {
	var diags diag.Diagnostics
	diags.Append(id.SetAttribute(ctx, path.Root("organization"), org)...)
	diags.Append(id.SetAttribute(ctx, path.Root("site"), site)...)
	diags.Append(id.SetAttribute(ctx, path.Root("mcp_server"), server)...)
	return diags
}

func (r *siteGuardrailsResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan siteGuardrailsModel
	if resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...); resp.Diagnostics.HasError() || !r.save(ctx, &plan, nil, &resp.Diagnostics) {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
	resp.Diagnostics.Append(r.setIdentity(ctx, resp.Identity, plan.Organization.ValueString(), plan.Site.ValueString(), plan.MCPServer.ValueString())...)
}

func (r *siteGuardrailsResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state siteGuardrailsModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() || !r.save(ctx, &plan, &state, &resp.Diagnostics) {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
	resp.Diagnostics.Append(r.setIdentity(ctx, resp.Identity, plan.Organization.ValueString(), plan.Site.ValueString(), plan.MCPServer.ValueString())...)
}

func (r *siteGuardrailsResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state siteGuardrailsModel
	if resp.Diagnostics.Append(req.State.Get(ctx, &state)...); resp.Diagnostics.HasError() {
		return
	}
	org, site, server := state.Organization.ValueString(), state.Site.ValueString(), state.MCPServer.ValueString()
	held, found, err := r.get(ctx, org, site, server)
	if err == nil && found {
		err = held.problem()
	}
	if err != nil {
		addError(&resp.Diagnostics, "Could not read the guardrails", err)
		return
	}
	if !found || len(held.Guardrails) == 0 {
		removeGone(ctx, resp, map[string]string{"organization": org, "site": site, "mcp_server": server})
		return
	}
	state.Guardrails = guardrailsFromView(held.Guardrails, state.Guardrails)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
	resp.Diagnostics.Append(r.setIdentity(ctx, resp.Identity, org, site, server)...)
}

func (r *siteGuardrailsResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var org, site, server types.String
	resp.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root("organization"), &org)...)
	resp.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root("site"), &site)...)
	resp.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root("mcp_server"), &server)...)
	if resp.Diagnostics.HasError() {
		return
	}
	defer lockSite(org.ValueString(), site.ValueString())()
	err := r.data.client.Do(ctx, http.MethodPatch, r.path(org.ValueString(), site.ValueString()), nil,
		map[string]any{"mcpServer": server.ValueString(), "guardrails": []any{}, "confirm": site.ValueString()}, nil)
	if client.IsNotFound(err) {
		err = goneOrError(ctx, r.data.client, org.ValueString(), orgProbe, err)
	}
	if err != nil {
		addError(&resp.Diagnostics, "Could not remove the guardrails", err)
	}
}

func (r *siteGuardrailsResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	var parts []string
	if req.ID != "" {
		parts = strings.Split(req.ID, "/")
	} else {
		for _, k := range []string{"organization", "site", "mcp_server"} {
			var v types.String
			resp.Diagnostics.Append(req.Identity.GetAttribute(ctx, path.Root(k), &v)...)
			parts = append(parts, v.ValueString())
		}
	}
	if resp.Diagnostics.HasError() {
		return
	}
	if len(parts) != 3 || !slugRE.MatchString(parts[0]) || !slugRE.MatchString(parts[1]) || !slugRE.MatchString(parts[2]) {
		resp.Diagnostics.AddError("Invalid import id", fmt.Sprintf("Expected <organization>/<site>/<mcp_server>, got %q.", strings.Join(parts, "/")))
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("organization"), parts[0])...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("site"), parts[1])...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("mcp_server"), parts[2])...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), strings.Join(parts, "/"))...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("guardrails"), []guardrailModel{})...)
	resp.Diagnostics.Append(r.setIdentity(ctx, resp.Identity, parts[0], parts[1], parts[2])...)
}
