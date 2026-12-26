package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/setdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/getauthproxy/terraform-provider-authproxy/internal/client"
)

// authproxy_access_policy: an organization access policy (ADR-030 §9, ADR-046), the registry's access_policies_create /
// _get / _update / _delete (x-resources `access_policy`, key `policy`). One rule: an effect and conditions that must all
// hold. A policy whose stored rules this provider can't express (claim values that aren't strings, rules a newer
// AuthProxy added) is refused at read time instead of being rewritten.

type accessPolicyResource struct{ data *providerData }

func newAccessPolicyResource() resource.Resource { return &accessPolicyResource{} }

var (
	_ resource.ResourceWithConfigure      = (*accessPolicyResource)(nil)
	_ resource.ResourceWithImportState    = (*accessPolicyResource)(nil)
	_ resource.ResourceWithIdentity       = (*accessPolicyResource)(nil)
	_ resource.ResourceWithModifyPlan     = (*accessPolicyResource)(nil)
	_ resource.ResourceWithValidateConfig = (*accessPolicyResource)(nil)
)

type accessPolicyModel struct {
	ID             types.String      `tfsdk:"id"`
	Organization   types.String      `tfsdk:"organization"`
	Slug           types.String      `tfsdk:"slug"`
	Name           types.String      `tfsdk:"name"`
	Description    types.String      `tfsdk:"description"`
	Effect         types.String      `tfsdk:"effect"`
	Rules          *policyRulesModel `tfsdk:"rules"`
	AccessPolicyID types.String      `tfsdk:"access_policy_id"`
	AllowsEveryone types.Bool        `tfsdk:"allows_everyone"`
	Warnings       types.List        `tfsdk:"warnings"`
}

type policyRulesModel struct {
	Emails                   types.Set             `tfsdk:"emails"`
	Domains                  types.Set             `tfsdk:"domains"`
	RequireIdentityProviders []idpRequirementModel `tfsdk:"require_identity_providers"`
	ServiceAccounts          types.Set             `tfsdk:"service_accounts"`
	IPRanges                 *inNotInModel         `tfsdk:"ip_ranges"`
	Countries                *inNotInModel         `tfsdk:"countries"`
	Groups                   *policyGroupsModel    `tfsdk:"groups"`
	Claim                    *policyClaimModel     `tfsdk:"claim"`
	GitHub                   *policyGitHubModel    `tfsdk:"github"`
	Clients                  *policyClientsModel   `tfsdk:"clients"`
}

type idpRequirementModel struct {
	IdentityProvider types.String `tfsdk:"identity_provider"`
	Tenants          types.Set    `tfsdk:"tenants"`
}

type inNotInModel struct {
	In    types.Set `tfsdk:"in"`
	NotIn types.Set `tfsdk:"not_in"`
}

type policyGroupsModel struct {
	IdentityProvider types.String `tfsdk:"identity_provider"`
	Groups           types.Set    `tfsdk:"groups"`
}

type policyClaimModel struct {
	IdentityProvider types.String `tfsdk:"identity_provider"`
	Path             types.List   `tfsdk:"path"`
	Values           types.List   `tfsdk:"values"`
}

type policyGitHubModel struct {
	Orgs  types.Set `tfsdk:"orgs"`
	Teams types.Set `tfsdk:"teams"`
}

type policyClientsModel struct {
	Registered types.Set `tfsdk:"registered"`
	Hosts      types.Set `tfsdk:"hosts"`
}

// The API's view (the part the resource reads).
type accessPolicyView struct {
	ID          string  `json:"id"`
	Slug        string  `json:"slug"`
	UpdatedAt   *string `json:"updatedAt"`
	Name        string  `json:"name"`
	Description *string `json:"description"`
	Effect      string  `json:"effect"`
	Rules       struct {
		Emails                   []string `json:"emails"`
		Domains                  []string `json:"domains"`
		RequireIdentityProviders []struct {
			IdentityProvider string   `json:"identityProvider"`
			Tenants          []string `json:"tenants"`
		} `json:"requireIdentityProviders"`
		ServiceAccounts []struct {
			ServiceAccount string `json:"serviceAccount"`
		} `json:"serviceAccounts"`
		IPRanges  *inNotInView `json:"ipRanges"`
		Countries *inNotInView `json:"countries"`
		Groups    *struct {
			IdentityProvider string   `json:"identityProvider"`
			Groups           []string `json:"groups"`
		} `json:"groups"`
		Claim *struct {
			IdentityProvider string   `json:"identityProvider"`
			Path             []string `json:"path"`
			Values           []any    `json:"values"`
		} `json:"claim"`
		GitHub *struct {
			Orgs  []string `json:"orgs"`
			Teams []string `json:"teams"`
		} `json:"github"`
		Clients *struct {
			Registered []struct {
				RegisteredClient string `json:"registeredClient"`
			} `json:"registered"`
			Hosts []string `json:"hosts"`
		} `json:"clients"`
	} `json:"rules"`
	RulesEditable  bool     `json:"rulesEditable"`
	AllowsEveryone bool     `json:"allowsEveryone"`
	Warnings       []string `json:"warnings"`
	// unknownRules: non-null `rules` keys this provider doesn't know (a newer server's condition).
	unknownRules []string
}

var knownRuleKeys = map[string]bool{"emails": true, "domains": true, "requireIdentityProviders": true, "serviceAccounts": true,
	"ipRanges": true, "countries": true, "groups": true, "claim": true, "github": true, "clients": true}

func (v *accessPolicyView) UnmarshalJSON(raw []byte) error {
	type plain accessPolicyView
	if err := json.Unmarshal(raw, (*plain)(v)); err != nil {
		return err
	}
	var rest struct {
		Rules map[string]json.RawMessage `json:"rules"`
	}
	if err := json.Unmarshal(raw, &rest); err != nil {
		return err
	}
	v.unknownRules = nil
	for k, val := range rest.Rules {
		if !knownRuleKeys[k] && string(val) != "null" {
			v.unknownRules = append(v.unknownRules, k)
		}
	}
	sort.Strings(v.unknownRules)
	return nil
}

type inNotInView struct {
	In    []string `json:"in,omitempty"`
	NotIn []string `json:"notIn,omitempty"`
}

type accessPolicyEnvelope struct {
	AccessPolicy accessPolicyView `json:"accessPolicy"`
}

var (
	tenantRE  = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	countryRE = regexp.MustCompile(`^[A-Z0-9]{2}$`)
	cidrRE    = regexp.MustCompile(`^[0-9A-Fa-f:.]+(/[0-9]{1,3})?$`)
)

func emptyStringSet() types.Set { return types.SetValueMust(types.StringType, []attr.Value{}) }

func (r *accessPolicyResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_access_policy"
}

func (r *accessPolicyResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	replace := []planmodifier.String{stringplanmodifier.RequiresReplace(), stringplanmodifier.UseStateForUnknown()}
	keep := []planmodifier.String{stringplanmodifier.UseStateForUnknown()}
	strSet := func(desc string, rule stringRule, max int, dflt bool) schema.SetAttribute {
		a := schema.SetAttribute{ElementType: types.StringType, Optional: true, MarkdownDescription: desc,
			Validators: []validator.Set{eachString{rule: rule, max: max}}}
		if dflt {
			a.Computed = true
			a.Default = setdefault.StaticValue(emptyStringSet())
		}
		return a
	}
	inNotIn := func(desc string, rule stringRule, max int) schema.SingleNestedAttribute {
		return schema.SingleNestedAttribute{Optional: true, MarkdownDescription: desc + " Give `in` (only from) or `not_in` (not from), not both.",
			Attributes: map[string]schema.Attribute{
				"in":     strSet("Only from these.", rule, max, false),
				"not_in": strSet("Not from these.", rule, max, false),
			}}
	}
	resp.Schema = schema.Schema{
		MarkdownDescription: "An organization access policy: one rule, `allow` (who gets in) or `deny` (who is refused, whatever " +
			"any allow says). `emails` and `domains` are alternatives (somebody in either one matches); every other condition given " +
			"must hold too (the values inside one condition are alternatives). Attach it to sites with " +
			"`authproxy_site_access_policy`; a change applies to every site it is attached to.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{Computed: true, PlanModifiers: keep, MarkdownDescription: "`<organization>/<slug>`, also the import id."},
			"organization": schema.StringAttribute{Optional: true, Computed: true, PlanModifiers: replace,
				Validators:          []validator.String{slugValue()},
				MarkdownDescription: "The organization's slug; the provider's `organization` when not set. Changing it replaces the policy."},
			"slug": schema.StringAttribute{Optional: true, Computed: true, PlanModifiers: replace, Validators: []validator.String{slugValue()},
				MarkdownDescription: "Its slug in the organization; made from `name` when not set. Changing it replaces the policy."},
			"name": schema.StringAttribute{Required: true, Validators: []validator.String{trimmedText(1, 100)}, MarkdownDescription: "Name."},
			"description": schema.StringAttribute{Optional: true, Computed: true, Default: stringdefault.StaticString(""),
				Validators: []validator.String{trimmedText(0, 500)}, MarkdownDescription: "Free text; empty when not set."},
			"effect": schema.StringAttribute{Optional: true, Computed: true, Default: stringdefault.StaticString("allow"),
				Validators: []validator.String{oneOf("allow", "deny")}, MarkdownDescription: "`allow` (default) or `deny`."},
			"rules": schema.SingleNestedAttribute{Required: true, MarkdownDescription: "The conditions.",
				Attributes: map[string]schema.Attribute{
					"emails": strSet("Emails (lowercase): somebody in `emails` or in `domains` matches. An allow without either must name a group, a claim, GitHub organizations or teams, or service accounts. `*` alone matches every signed-in user.",
						lowerTrimmed(254), 100, true),
					"domains": strSet("Email domains (lowercase), or `*`: an alternative to `emails`, not a further condition.", lowerTrimmed(253), 10, true),
					"require_identity_providers": schema.SetNestedAttribute{Optional: true, Computed: true,
						Default: setdefault.StaticValue(types.SetValueMust(types.ObjectType{AttrTypes: map[string]attr.Type{
							"identity_provider": types.StringType, "tenants": types.SetType{ElemType: types.StringType}}}, []attr.Value{})),
						MarkdownDescription: "Match only sign-ins through these identity providers (by slug: `google`, `github`, `microsoft` or an organization provider); empty = any.",
						NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
							"identity_provider": schema.StringAttribute{Required: true, Validators: []validator.String{slugValue()},
								MarkdownDescription: "The identity provider's slug: `google`, `github`, `microsoft` or an organization provider."},
							"tenants": schema.SetAttribute{ElementType: types.StringType, Optional: true,
								Validators:          []validator.Set{eachString{rule: matches(tenantRE, "a lowercase Entra tenant id (GUID)"), max: 20}},
								MarkdownDescription: "Built-in `microsoft` only: the Entra tenants (directory ids) a sign-in must come from."},
						}}},
					"service_accounts": strSet("Service accounts (by slug) this policy matches.", slugValue(), 100, true),
					"ip_ranges":        inNotIn("Client IP ranges (CIDR or address).", matches(cidrRE, "an IP address or CIDR range"), 100),
					"countries":        inNotIn("Countries (ISO 3166-1 alpha-2, uppercase), from IP geolocation: a signal, not a boundary.", matches(countryRE, "a two-letter uppercase country code"), 250),
					"groups": schema.SingleNestedAttribute{Optional: true,
						MarkdownDescription: "Members of any of these groups of one organization OIDC provider.",
						Attributes: map[string]schema.Attribute{
							"identity_provider": schema.StringAttribute{Required: true, Validators: []validator.String{slugValue()},
								MarkdownDescription: "The organization OIDC provider (by slug) whose groups claim is read."},
							"groups": schema.SetAttribute{ElementType: types.StringType, Required: true,
								Validators:          []validator.Set{eachString{rule: ruleString(true), max: 100}},
								MarkdownDescription: "Group names or ids as the provider sends them (1-100); a member of any one matches."},
						}},
					"claim": schema.SingleNestedAttribute{Optional: true,
						MarkdownDescription: "A claim of one OIDC provider (or `hd` of the built-in `google`) equals, or contains, any of `values`. String values only in this version.",
						Attributes: map[string]schema.Attribute{
							"identity_provider": schema.StringAttribute{Required: true, Validators: []validator.String{slugValue()},
								MarkdownDescription: "The identity provider (by slug) whose claim is read: an organization OIDC provider, or `google` for `hd`."},
							"path": schema.ListAttribute{ElementType: types.StringType, Required: true,
								Validators:          []validator.List{eachString{rule: ruleString(true), max: 4}},
								MarkdownDescription: "The claim's path, one segment per nested object (1-4), e.g. `[\"realm_access\", \"roles\"]`."},
							"values": schema.ListAttribute{ElementType: types.StringType, Required: true,
								Validators:          []validator.List{eachString{rule: ruleString(false), max: 100}},
								MarkdownDescription: "Accepted values (1-100, no duplicates): the claim equals one, or is a list that contains one."},
						}},
					"github": schema.SingleNestedAttribute{Optional: true,
						MarkdownDescription: "Members of any of these GitHub organizations or teams (`org/team-slug`), built-in GitHub sign-in only.",
						Attributes: map[string]schema.Attribute{
							"orgs":  strSet("Organization logins (lowercase).", lowerTrimmed(160), 100, true),
							"teams": strSet("Teams as `org/team-slug` (lowercase).", lowerTrimmed(160), 100, true),
						}},
					"clients": schema.SingleNestedAttribute{Optional: true,
						MarkdownDescription: "The app a request comes from: any of these registered clients or websites. For `mcp` and `api` " +
							"sites (a browser on a `web` site is no app, so an allow with it admits nobody there), and not together " +
							"with `service_accounts`. A deny that names a website also refuses every app AuthProxy can't identify.",
						Attributes: map[string]schema.Attribute{
							"registered": strSet("Registered clients of the organization (by slug), confidential ones only: they prove "+
								"themselves with their secret.", slugValue(), 100, true),
							"hosts": strSet("Websites that receive the sign-in, as exact lowercase host names (`claude.ai`).", lowerTrimmed(253), 100, true),
						}},
				}},
			"access_policy_id": schema.StringAttribute{Computed: true, PlanModifiers: keep, MarkdownDescription: "AuthProxy's internal id."},
			"allows_everyone":  schema.BoolAttribute{Computed: true, MarkdownDescription: "True when the policy admits every signed-in user."},
			"warnings": schema.ListAttribute{ElementType: types.StringType, Computed: true,
				MarkdownDescription: "AuthProxy's warnings about the rule (a provider that no longer exists, a user-editable claim, …)."},
		},
	}
}

func (r *accessPolicyResource) IdentitySchema(_ context.Context, _ resource.IdentitySchemaRequest, resp *resource.IdentitySchemaResponse) {
	resp.IdentitySchema = entityIdentitySchema()
}

func (r *accessPolicyResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if data := configureData(req, resp); data != nil {
		r.data = data
	}
}

func (r *accessPolicyResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	planOrganization(ctx, r.data, req, resp, "access_policy_id")
}

// ValidateConfig: the checks across fields (one of in / not_in, non-empty lists).
func (r *accessPolicyResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var cfg accessPolicyModel
	if unknownStructure(req.Config.Raw) {
		return // a whole condition from a variable or another resource: checked once it is known, and by AuthProxy
	}
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() || cfg.Rules == nil {
		return
	}
	for name, l := range map[string]*inNotInModel{"ip_ranges": cfg.Rules.IPRanges, "countries": cfg.Rules.Countries} {
		if l == nil || l.In.IsUnknown() || l.NotIn.IsUnknown() {
			continue
		}
		in, notIn := len(l.In.Elements()), len(l.NotIn.Elements())
		for key, set := range map[string]types.Set{"in": l.In, "not_in": l.NotIn} {
			if !set.IsNull() && len(set.Elements()) == 0 {
				resp.Diagnostics.AddAttributeError(path.Root("rules").AtName(name).AtName(key), "Invalid condition",
					"Leave `"+key+"` out rather than empty (AuthProxy stores an empty list as none).")
			}
		}
		if (in > 0) == (notIn > 0) {
			resp.Diagnostics.AddAttributeError(path.Root("rules").AtName(name), "Invalid condition",
				"Give a non-empty `in` or `not_in`, not both. Leave the condition out for none.")
		}
	}
	if g := cfg.Rules.Groups; g != nil && !g.Groups.IsUnknown() && len(g.Groups.Elements()) == 0 {
		resp.Diagnostics.AddAttributeError(path.Root("rules").AtName("groups").AtName("groups"), "Invalid condition", "Give at least one group.")
	}
	if c := cfg.Rules.Claim; c != nil {
		if !c.Values.IsUnknown() && len(c.Values.Elements()) == 0 {
			resp.Diagnostics.AddAttributeError(path.Root("rules").AtName("claim").AtName("values"), "Invalid condition", "Give at least one value.")
		}
		if !c.Path.IsUnknown() && len(c.Path.Elements()) == 0 {
			resp.Diagnostics.AddAttributeError(path.Root("rules").AtName("claim").AtName("path"), "Invalid condition", "Give the claim's path.")
		}
	}
	if g := cfg.Rules.GitHub; g != nil && !g.Orgs.IsUnknown() && !g.Teams.IsUnknown() && len(g.Orgs.Elements())+len(g.Teams.Elements()) == 0 {
		resp.Diagnostics.AddAttributeError(path.Root("rules").AtName("github"), "Invalid condition",
			"Give at least one organization or team. Leave the condition out for none.")
	}
	if c := cfg.Rules.Clients; c != nil && !c.Registered.IsUnknown() && !c.Hosts.IsUnknown() && len(c.Registered.Elements())+len(c.Hosts.Elements()) == 0 {
		resp.Diagnostics.AddAttributeError(path.Root("rules").AtName("clients"), "Invalid condition",
			"Give at least one registered client or website. Leave the condition out for none.")
	}
	if cfg.Rules.Clients != nil && len(cfg.Rules.ServiceAccounts.Elements()) > 0 {
		resp.Diagnostics.AddAttributeError(path.Root("rules").AtName("clients"), "Invalid condition",
			"A service account uses no app, so a policy with both matches nobody: use two policies.")
	}
	if c := cfg.Rules.Claim; c != nil && !c.Values.IsUnknown() {
		google := !c.IdentityProvider.IsUnknown() && c.IdentityProvider.ValueString() == "google"
		seen := map[string]bool{}
		for _, e := range c.Values.Elements() {
			v, ok := e.(types.String)
			if !ok || v.IsUnknown() || v.IsNull() {
				continue
			}
			if seen[v.ValueString()] {
				resp.Diagnostics.AddAttributeError(path.Root("rules").AtName("claim").AtName("values"), "Invalid condition",
					fmt.Sprintf("%q is listed twice (AuthProxy keeps one).", v.ValueString()))
			}
			seen[v.ValueString()] = true
			if google && v.ValueString() != strings.ToLower(jsTrim(v.ValueString())) {
				resp.Diagnostics.AddAttributeError(path.Root("rules").AtName("claim").AtName("values"), "Invalid condition",
					fmt.Sprintf("%q: a Google `hd` value is a domain, lowercase and without spaces (AuthProxy stores it that way).", v.ValueString()))
			}
		}
	}
	if n := len(cfg.Rules.RequireIdentityProviders); n > 10 {
		resp.Diagnostics.AddAttributeError(path.Root("rules").AtName("require_identity_providers"), "Invalid condition",
			fmt.Sprintf("has %d entries; 10 at most.", n))
	}
	seenIdP := map[string]bool{}
	for _, req := range cfg.Rules.RequireIdentityProviders {
		if p := req.IdentityProvider; !p.IsUnknown() && !p.IsNull() {
			if seenIdP[p.ValueString()] {
				resp.Diagnostics.AddAttributeError(path.Root("rules").AtName("require_identity_providers"), "Invalid condition",
					fmt.Sprintf("%q is listed twice (AuthProxy merges them): give it once, with all its tenants.", p.ValueString()))
			}
			seenIdP[p.ValueString()] = true
		}
	}
	for _, req := range cfg.Rules.RequireIdentityProviders {
		if !req.Tenants.IsNull() && !req.Tenants.IsUnknown() && len(req.Tenants.Elements()) == 0 {
			resp.Diagnostics.AddAttributeError(path.Root("rules").AtName("require_identity_providers"), "Invalid condition",
				"Leave `tenants` out rather than empty.")
		}
	}
}

func setStrings(s types.Set) []string {
	out := []string{}
	if s.IsNull() || s.IsUnknown() {
		return out
	}
	for _, v := range s.Elements() {
		out = append(out, v.(types.String).ValueString())
	}
	return out
}

func listStrings(l types.List) []string {
	out := []string{}
	if l.IsNull() || l.IsUnknown() {
		return out
	}
	for _, v := range l.Elements() {
		out = append(out, v.(types.String).ValueString())
	}
	return out
}

func stringSet(values []string) types.Set {
	vals := make([]attr.Value, 0, len(values))
	for _, v := range values {
		vals = append(vals, types.StringValue(v))
	}
	return types.SetValueMust(types.StringType, vals)
}

func stringList(values []string) types.List {
	vals := make([]attr.Value, 0, len(values))
	for _, v := range values {
		vals = append(vals, types.StringValue(v))
	}
	return types.ListValueMust(types.StringType, vals)
}

// rulesBody is the API's `rules`: every condition, null for the ones not set, so the API's "omitted keeps" never leaves
// a condition the configuration removed.
func (m *policyRulesModel) rulesBody() map[string]any {
	reqs := []any{}
	for _, r := range m.RequireIdentityProviders {
		item := map[string]any{"identityProvider": r.IdentityProvider.ValueString()}
		if t := setStrings(r.Tenants); len(t) > 0 {
			item["tenants"] = t
		}
		reqs = append(reqs, item)
	}
	b := map[string]any{
		"emails":                   setStrings(m.Emails),
		"domains":                  setStrings(m.Domains),
		"requireIdentityProviders": reqs,
		"serviceAccounts":          setStrings(m.ServiceAccounts),
		"ipRanges":                 nil,
		"countries":                nil,
		"groups":                   nil,
		"claim":                    nil,
		"github":                   nil,
		"clients":                  nil,
	}
	inNotIn := func(l *inNotInModel) any {
		if l == nil {
			return nil
		}
		if in := setStrings(l.In); len(in) > 0 {
			return map[string]any{"in": in}
		}
		return map[string]any{"notIn": setStrings(l.NotIn)}
	}
	b["ipRanges"] = inNotIn(m.IPRanges)
	b["countries"] = inNotIn(m.Countries)
	if g := m.Groups; g != nil {
		b["groups"] = map[string]any{"identityProvider": g.IdentityProvider.ValueString(), "groups": setStrings(g.Groups)}
	}
	if c := m.Claim; c != nil {
		vals := []any{}
		for _, v := range listStrings(c.Values) {
			vals = append(vals, v)
		}
		b["claim"] = map[string]any{"identityProvider": c.IdentityProvider.ValueString(), "path": listStrings(c.Path), "values": vals}
	}
	if g := m.GitHub; g != nil {
		b["github"] = map[string]any{"orgs": setStrings(g.Orgs), "teams": setStrings(g.Teams)}
	}
	if c := m.Clients; c != nil {
		b["clients"] = map[string]any{"registered": setStrings(c.Registered), "hosts": setStrings(c.Hosts)}
	}
	return b
}

func (m *accessPolicyModel) createBody() map[string]any {
	b := map[string]any{"name": m.Name.ValueString(), "effect": m.Effect.ValueString(), "rules": m.Rules.rulesBody()}
	if s := m.Slug.ValueString(); !m.Slug.IsUnknown() && s != "" {
		b["slug"] = s
	}
	if d := m.Description.ValueString(); d != "" {
		b["description"] = d
	}
	return b
}

func (m *accessPolicyModel) updateBody() map[string]any {
	return map[string]any{"name": m.Name.ValueString(), "description": m.Description.ValueString(),
		"effect": m.Effect.ValueString(), "rules": m.Rules.rulesBody()}
}

// fromView copies the API's view into the model; an error when the policy holds what this provider can't manage.
func (m *accessPolicyModel) fromView(org string, v accessPolicyView) error {
	if v.Effect != "allow" && v.Effect != "deny" {
		return fmt.Errorf("the policy %q has an effect this provider doesn't know (%q): manage it in the dashboard, or upgrade the provider", v.Slug, v.Effect)
	}
	if len(v.unknownRules) > 0 {
		return fmt.Errorf("the policy %q has conditions this provider doesn't know (%s): manage it in the dashboard, or upgrade the provider",
			v.Slug, strings.Join(v.unknownRules, ", "))
	}
	if !v.RulesEditable {
		return fmt.Errorf("the policy %q holds rules this version of AuthProxy's API marks as not editable: manage it in the dashboard", v.Slug)
	}
	rules := &policyRulesModel{
		Emails:                   stringSet(v.Rules.Emails),
		Domains:                  stringSet(v.Rules.Domains),
		RequireIdentityProviders: []idpRequirementModel{},
	}
	for _, r := range v.Rules.RequireIdentityProviders {
		t := types.SetNull(types.StringType)
		if len(r.Tenants) > 0 {
			t = stringSet(r.Tenants)
		}
		rules.RequireIdentityProviders = append(rules.RequireIdentityProviders, idpRequirementModel{IdentityProvider: types.StringValue(r.IdentityProvider), Tenants: t})
	}
	sas := []string{}
	for _, s := range v.Rules.ServiceAccounts {
		sas = append(sas, s.ServiceAccount)
	}
	rules.ServiceAccounts = stringSet(sas)
	inNotIn := func(l *inNotInView) *inNotInModel {
		if l == nil || (len(l.In) == 0 && len(l.NotIn) == 0) {
			return nil
		}
		out := &inNotInModel{In: types.SetNull(types.StringType), NotIn: types.SetNull(types.StringType)}
		if len(l.In) > 0 {
			out.In = stringSet(l.In)
		} else {
			out.NotIn = stringSet(l.NotIn)
		}
		return out
	}
	rules.IPRanges = inNotIn(v.Rules.IPRanges)
	rules.Countries = inNotIn(v.Rules.Countries)
	if g := v.Rules.Groups; g != nil {
		rules.Groups = &policyGroupsModel{IdentityProvider: types.StringValue(g.IdentityProvider), Groups: stringSet(g.Groups)}
	}
	if c := v.Rules.Claim; c != nil {
		vals := []string{}
		for _, x := range c.Values {
			s, ok := x.(string)
			if !ok {
				return fmt.Errorf("the policy %q has a claim value that isn't a string (%v): this provider version manages string values only; manage it in the dashboard", v.Slug, x)
			}
			vals = append(vals, s)
		}
		rules.Claim = &policyClaimModel{IdentityProvider: types.StringValue(c.IdentityProvider), Path: stringList(c.Path), Values: stringList(vals)}
	}
	if g := v.Rules.GitHub; g != nil {
		rules.GitHub = &policyGitHubModel{Orgs: stringSet(g.Orgs), Teams: stringSet(g.Teams)}
	}
	if c := v.Rules.Clients; c != nil {
		registered := []string{}
		for _, x := range c.Registered {
			registered = append(registered, x.RegisteredClient)
		}
		rules.Clients = &policyClientsModel{Registered: stringSet(registered), Hosts: stringSet(c.Hosts)}
	}
	m.Organization = types.StringValue(org)
	m.Slug = types.StringValue(v.Slug)
	m.ID = types.StringValue(org + "/" + v.Slug)
	m.AccessPolicyID = types.StringValue(v.ID)
	m.Name = types.StringValue(v.Name)
	m.Description = types.StringValue("")
	if v.Description != nil {
		m.Description = types.StringValue(*v.Description)
	}
	m.Effect = types.StringValue(v.Effect)
	m.Rules = rules
	m.AllowsEveryone = types.BoolValue(v.AllowsEveryone)
	if v.Warnings == nil {
		v.Warnings = []string{}
	}
	m.Warnings = stringList(v.Warnings)
	return nil
}

func (r *accessPolicyResource) path(org string, slug ...string) string {
	return client.Path(append([]string{"api", org, "access-policies"}, slug...)...)
}

func (r *accessPolicyResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan accessPolicyModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	org := plan.Organization.ValueString()
	var out accessPolicyEnvelope
	if err := r.data.client.Do(ctx, http.MethodPost, r.path(org), nil, plan.createBody(), &out); err != nil {
		addError(&resp.Diagnostics, "Could not create the access policy", err)
		return
	}
	if err := plan.fromView(org, out.AccessPolicy); err != nil {
		addError(&resp.Diagnostics, "Created the access policy, but can't manage it", err)
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
	resp.Diagnostics.Append(keepVersion(ctx, resp.Private, out.AccessPolicy.UpdatedAt)...)
	resp.Diagnostics.Append(resp.Identity.Set(ctx, entityIdentity(org, out.AccessPolicy.Slug))...)
}

func (r *accessPolicyResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state accessPolicyModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	org, slug := state.Organization.ValueString(), state.Slug.ValueString()
	var out accessPolicyEnvelope
	err := r.data.client.Do(ctx, http.MethodGet, r.path(org, slug), nil, nil, &out)
	if client.IsNotFound(err) {
		if orgErr := goneOrError(ctx, r.data.client, org, "access-policies", err); orgErr != nil {
			addError(&resp.Diagnostics, "Could not read the access policy", orgErr)
			return
		}
		removeGone(ctx, resp, map[string]string{"organization": org, "slug": slug})
		return
	}
	if err == nil {
		err = state.fromView(org, out.AccessPolicy)
	}
	if err != nil {
		addError(&resp.Diagnostics, "Could not read the access policy", err)
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
	resp.Diagnostics.Append(keepVersion(ctx, resp.Private, out.AccessPolicy.UpdatedAt)...)
	resp.Diagnostics.Append(resp.Identity.Set(ctx, entityIdentity(org, slug))...)
}

func (r *accessPolicyResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan accessPolicyModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	org, slug := plan.Organization.ValueString(), plan.Slug.ValueString()
	var out accessPolicyEnvelope
	body := plan.updateBody()
	if err := expectVersion(ctx, req.Private, body); err != nil {
		addError(&resp.Diagnostics, "Could not update the access policy", err)
		return
	}
	if err := r.data.client.Do(ctx, http.MethodPatch, r.path(org, slug), nil, body, &out); err != nil {
		addError(&resp.Diagnostics, "Could not update the access policy", err)
		return
	}
	if err := plan.fromView(org, out.AccessPolicy); err != nil {
		addError(&resp.Diagnostics, "Updated the access policy, but can't manage it", err)
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
	resp.Diagnostics.Append(keepVersion(ctx, resp.Private, out.AccessPolicy.UpdatedAt)...)
	resp.Diagnostics.Append(resp.Identity.Set(ctx, entityIdentity(org, slug))...)
}

func (r *accessPolicyResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state accessPolicyModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	org, slug := state.Organization.ValueString(), state.Slug.ValueString()
	// `confirm` names the target again; a policy still attached to a site answers 409 `in_use`.
	err := r.data.client.Do(ctx, http.MethodDelete, r.path(org, slug), url.Values{"confirm": {slug}}, nil, nil)
	if client.IsNotFound(err) {
		err = goneOrError(ctx, r.data.client, org, "access-policies", err)
	}
	if err != nil {
		addError(&resp.Diagnostics, "Could not delete the access policy", err)
	}
}

func (r *accessPolicyResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	importEntity(ctx, req, resp)
}

// unknownStructure: whether an object, or a list or set of objects, isn't known yet: the models can't hold one.
func unknownStructure(raw tftypes.Value) bool {
	found := false
	_ = tftypes.Walk(raw, func(_ *tftypes.AttributePath, v tftypes.Value) (bool, error) {
		if v.IsKnown() {
			return !found, nil
		}
		t := v.Type()
		switch c := t.(type) {
		case tftypes.List:
			t = c.ElementType
		case tftypes.Set:
			t = c.ElementType
		}
		_, object := t.(tftypes.Object)
		found = found || object
		return false, nil
	})
	return found
}
