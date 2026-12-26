package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/identityschema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/mapplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/getauthproxy/terraform-provider-authproxy/internal/client"
)

// authproxy_service_account_workload_identity: a CI or cloud workload whose own token opens what a service account opens
// (x-resources child `service_account_workload_identity`; ADR-020 / ADR-060). AuthProxy never edits one: it is added,
// turned off or on, and revoked, so every other change replaces it. It is read from its account's view.

type workloadIdentityResource struct{ data *providerData }

func newWorkloadIdentityResource() resource.Resource { return &workloadIdentityResource{} }

var (
	_ resource.ResourceWithConfigure      = (*workloadIdentityResource)(nil)
	_ resource.ResourceWithImportState    = (*workloadIdentityResource)(nil)
	_ resource.ResourceWithIdentity       = (*workloadIdentityResource)(nil)
	_ resource.ResourceWithModifyPlan     = (*workloadIdentityResource)(nil)
	_ resource.ResourceWithValidateConfig = (*workloadIdentityResource)(nil)
)

type workloadIdentityModel struct {
	ID                    types.String `tfsdk:"id"`
	Organization          types.String `tfsdk:"organization"`
	ServiceAccount        types.String `tfsdk:"service_account"`
	Name                  types.String `tfsdk:"name"`
	Preset                types.String `tfsdk:"preset"`
	Variant               types.String `tfsdk:"variant"`
	Params                types.Map    `tfsdk:"params"`
	Fields                types.Map    `tfsdk:"fields"`
	AcknowledgeTenantWide types.Bool   `tfsdk:"acknowledge_tenant_wide"`
	Issuer                types.String `tfsdk:"issuer"`
	Audience              types.String `tfsdk:"audience"`
	SubjectPattern        types.String `tfsdk:"subject_pattern"`
	Claims                types.Map    `tfsdk:"claims"`
	Rules                 types.List   `tfsdk:"rules"`
	Scopes                types.String `tfsdk:"scopes"`
	Enabled               types.Bool   `tfsdk:"enabled"`
	IdentityID            types.String `tfsdk:"identity_id"`
}

type workloadIdentityIdentity struct {
	Organization   types.String `tfsdk:"organization"`
	ServiceAccount types.String `tfsdk:"service_account"`
	IdentityID     types.String `tfsdk:"identity_id"`
}

type workloadIdentityView struct {
	ID             string  `json:"id"`
	Name           string  `json:"name"`
	Issuer         string  `json:"issuer"`
	Audience       string  `json:"audience"`
	SubjectPattern *string `json:"subjectPattern"`
	ClaimMatch     *string `json:"claimMatch"`
	Scopes         string  `json:"scopes"`
	Enabled        bool    `json:"enabled"`
	ClaimRules     []struct {
		Path  []string `json:"path"`
		AnyOf []string `json:"anyOf"`
	} `json:"claimRules"`
	Preset *struct {
		ID     string            `json:"id"`
		Issuer string            `json:"issuer"`
		Params map[string]string `json:"params"`
		Fields map[string]string `json:"fields"`
	} `json:"preset"`
}

type workloadIdentitiesEnvelope struct {
	ServiceAccount struct {
		FederatedCredentials []workloadIdentityView `json:"federatedCredentials"`
	} `json:"serviceAccount"`
}

var identityRuleAttrTypes = map[string]attr.Type{"path": types.ListType{ElemType: types.StringType}, "any_of": types.ListType{ElemType: types.StringType}}

// reservedClaimPrefix: AuthProxy's own markers among the stored conditions, never a claim.
const reservedClaimPrefix = "authproxy:"

func (r *workloadIdentityResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_service_account_workload_identity"
}

// workloadIssuer: an https issuer as AuthProxy stores it (canonical; a bare origin without its trailing slash).
func workloadIssuer() stringRule {
	return stringRule{desc: "an https:// issuer URL", check: func(v string) string {
		if msg := httpsURL().check(v); msg != "" {
			return msg
		}
		u, _ := url.Parse(v)
		switch {
		case len(v) > 500:
			return "is too long (500 characters at most)"
		case u.Path == "/" && u.RawQuery == "":
			return "must leave out the trailing slash after the host (AuthProxy does)"
		case u.Host != strings.ToLower(u.Host) || u.Port() == "443":
			return "must spell its host in lower case, without the default port"
		}
		return ""
	}}
}

// oneLineText: a condition's value: one line, no surrounding whitespace.
func oneLineText(max int) stringRule {
	return stringRule{desc: "one line of text", check: func(v string) string {
		if msg := trimmedText(1, max).check(v); msg != "" {
			return msg
		}
		if !noControlRE.MatchString(v) {
			return "must be one line without control characters"
		}
		return ""
	}}
}

func (r *workloadIdentityResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	replace := []planmodifier.String{stringplanmodifier.RequiresReplace(), stringplanmodifier.UseStateForUnknown()}
	keep := []planmodifier.String{stringplanmodifier.UseStateForUnknown()}
	resp.Schema = schema.Schema{
		MarkdownDescription: "A workload (GitHub Actions, GitLab CI, a cloud platform, any OpenID Connect issuer) that exchanges its own " +
			"short-lived token for the access of a service account: no stored secret. Give either a `preset` with its `fields`, or " +
			"`issuer`, `audience` and conditions. AuthProxy never edits an identity: any change but `enabled` replaces it, and " +
			"destroying one ends the access tokens made with it.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{Computed: true, PlanModifiers: keep,
				MarkdownDescription: "`<organization>/<service account>/<identity id>`, also the import id."},
			"organization": schema.StringAttribute{Optional: true, Computed: true, PlanModifiers: replace,
				Validators:          []validator.String{slugValue()},
				MarkdownDescription: "The organization's slug; the provider's `organization` when not set."},
			"service_account": schema.StringAttribute{Required: true, PlanModifiers: replace, Validators: []validator.String{slugValue()},
				MarkdownDescription: "The service account's slug."},
			"name": schema.StringAttribute{Required: true, PlanModifiers: replace, Validators: []validator.String{trimmedText(1, 100)},
				MarkdownDescription: "Name in the dashboard. Changing it replaces the identity."},
			"preset": schema.StringAttribute{Optional: true, Validators: []validator.String{trimmedText(1, 64)},
				MarkdownDescription: "The platform, such as `github-actions` (the data source `authproxy_workload_identity_presets` lists them " +
					"with their fields). Not with `issuer`, `subject_pattern` or `claims`."},
			"variant": schema.StringAttribute{Optional: true, Computed: true, PlanModifiers: keep, Validators: []validator.String{trimmedText(1, 64)},
				MarkdownDescription: "`preset`: which of the platform's issuers; the first one when not set. Removing it keeps the current one."},
			"params": schema.MapAttribute{Optional: true, ElementType: types.StringType, Validators: []validator.Map{eachMapValue{rule: oneLineText(253), max: 32}},
				MarkdownDescription: "`preset`: the issuer's parameters, such as `{ host = \"gitlab.example.com\" }`."},
			"fields": schema.MapAttribute{Optional: true, ElementType: types.StringType, Validators: []validator.Map{eachMapValue{rule: oneLineText(512), max: 32}},
				MarkdownDescription: "`preset`: what must match, by field key, such as `{ repositoryOwnerId = \"123456\" }`. Ids, not names: a name can be taken over."},
			"acknowledge_tenant_wide": schema.BoolAttribute{Optional: true,
				MarkdownDescription: "`preset`: `true` accepts conditions that admit a whole owner or organization."},
			"issuer": schema.StringAttribute{Optional: true, Computed: true, PlanModifiers: keep, Validators: []validator.String{workloadIssuer()},
				MarkdownDescription: "The token's `iss`. Required without `preset`, computed with one."},
			"audience": schema.StringAttribute{Optional: true, Computed: true, PlanModifiers: keep, Validators: []validator.String{trimmedText(1, 500)},
				MarkdownDescription: "The token's `aud`. Required without `preset`; with one, AuthProxy's own when not set (removing it keeps the current one)."},
			"subject_pattern": schema.StringAttribute{Optional: true, Validators: []validator.String{oneLineText(512)},
				MarkdownDescription: "What the token's `sub` must match; `*` stands for anything (4 at most). Without `preset`, give this or `claims`."},
			"claims": schema.MapAttribute{Optional: true, Computed: true, ElementType: types.StringType,
				PlanModifiers:       []planmodifier.Map{mapplanmodifier.UseStateForUnknown()},
				Validators:          []validator.Map{eachMapValue{rule: oneLineText(2000), max: 64, key: claimConditionName()}},
				MarkdownDescription: "Claims the token must carry with exactly these values. With `preset`, computed: what its fields became."},
			"rules": schema.ListNestedAttribute{Computed: true, PlanModifiers: []planmodifier.List{listplanmodifier.UseStateForUnknown()},
				MarkdownDescription: "Conditions a preset adds on nested claims or with wildcards.",
				NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
					"path":   schema.ListAttribute{Computed: true, ElementType: types.StringType, MarkdownDescription: "The claim's path."},
					"any_of": schema.ListAttribute{Computed: true, ElementType: types.StringType, MarkdownDescription: "Patterns, one of which must match."},
				}}},
			"scopes": schema.StringAttribute{Optional: true, Computed: true, Default: stringdefault.StaticString("mcp:use"),
				PlanModifiers: replace, Validators: []validator.String{scopeList()},
				MarkdownDescription: "Scopes its access tokens get, separated by single spaces (`mcp:use` when not set). Changing them replaces the identity."},
			"enabled": schema.BoolAttribute{Optional: true, Computed: true, Default: booldefault.StaticBool(true),
				MarkdownDescription: "`false` refuses the workload and ends the access tokens made with it; changed in place."},
			"identity_id": schema.StringAttribute{Computed: true, PlanModifiers: keep, MarkdownDescription: "AuthProxy's id of the identity."},
		},
	}
}

func claimConditionName() stringRule {
	return stringRule{desc: "a claim name", check: func(v string) string {
		switch {
		case v == "" || !noControlRE.MatchString(v) || strings.ContainsAny(v, "= "):
			return "is not a claim name (no spaces, no \"=\")"
		case strings.HasPrefix(strings.ToLower(v), reservedClaimPrefix):
			return "starts with authproxy:, which is reserved"
		}
		return ""
	}}
}

func (r *workloadIdentityResource) IdentitySchema(_ context.Context, _ resource.IdentitySchemaRequest, resp *resource.IdentitySchemaResponse) {
	resp.IdentitySchema = identityschema.Schema{Attributes: map[string]identityschema.Attribute{
		"organization":    identityschema.StringAttribute{RequiredForImport: true, Description: "The organization's slug."},
		"service_account": identityschema.StringAttribute{RequiredForImport: true, Description: "The service account's slug."},
		"identity_id":     identityschema.StringAttribute{RequiredForImport: true, Description: "AuthProxy's id of the workload identity."},
	}}
}

func (r *workloadIdentityResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if data := configureData(req, resp); data != nil {
		r.data = data
	}
}

func (r *workloadIdentityResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var c workloadIdentityModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &c)...)
	if resp.Diagnostics.HasError() || c.Preset.IsUnknown() {
		return
	}
	refuse := func(name, summary, msg string) { resp.Diagnostics.AddAttributeError(path.Root(name), summary, msg) }
	if a := c.Audience.ValueString(); c.Preset.ValueString() == "azure-managed-identity" && a != strings.ToLower(a) {
		refuse("audience", "Invalid value", "must be in lower case with this preset (AuthProxy stores it that way)")
	}
	if !c.Preset.IsNull() {
		for name, v := range map[string]attr.Value{"issuer": c.Issuer, "subject_pattern": c.SubjectPattern, "claims": c.Claims} {
			if known(v) { // one known only later may still be null
				refuse(name, "Invalid value", "give either a preset with its fields, or "+name+", not both")
			}
		}
		return
	}
	for name, v := range map[string]attr.Value{"variant": c.Variant, "params": c.Params, "fields": c.Fields, "acknowledge_tenant_wide": c.AcknowledgeTenantWide} {
		if m, ok := v.(types.Map); ok && len(m.Elements()) == 0 {
			continue // {}: a module's default
		}
		if known(v) {
			refuse(name, "Invalid value", "only with a preset; without one, put every condition in claims")
		}
	}
	for name, v := range map[string]attr.Value{"issuer": c.Issuer, "audience": c.Audience} {
		if v.IsNull() {
			refuse(name, "Missing value", "is required without a preset")
		}
	}
	if c.SubjectPattern.IsNull() && (c.Claims.IsNull() || (!c.Claims.IsUnknown() && len(c.Claims.Elements()) == 0)) {
		refuse("subject_pattern", "Missing value", "give a subject_pattern or at least one of claims: without a condition, every workload of the issuer would match")
	}
}

// sameMap: equal, where null and empty are the same.
func sameMap(a, b types.Map) bool {
	if a.IsUnknown() || b.IsUnknown() {
		return false
	}
	if len(a.Elements()) == 0 && len(b.Elements()) == 0 {
		return true
	}
	return a.Equal(b)
}

// replacedBy: the attribute that makes the configuration another identity than the one in state, or "". An identity
// written with raw conditions can read as a preset after an import (and the other way round while presets are off), so
// the two forms are compared by what they hold.
func (state *workloadIdentityModel) replacedBy(cfg *workloadIdentityModel) string {
	differs := func(c, s types.String) bool { return !c.IsNull() && !c.Equal(s) }
	if !cfg.Preset.IsNull() {
		switch {
		case !cfg.Preset.Equal(state.Preset):
			return "preset"
		case differs(cfg.Variant, state.Variant):
			return "variant"
		case !sameMap(cfg.Params, state.Params):
			return "params"
		case !sameMap(cfg.Fields, state.Fields):
			return "fields"
		case differs(cfg.Audience, state.Audience):
			return "audience"
		}
		return ""
	}
	switch {
	case !cfg.Issuer.Equal(state.Issuer):
		return "issuer"
	case !cfg.Audience.Equal(state.Audience):
		return "audience"
	case !cfg.SubjectPattern.Equal(state.SubjectPattern):
		return "subject_pattern"
	case !sameMap(cfg.Claims, state.Claims) || len(state.Rules.Elements()) > 0:
		return "claims"
	}
	return ""
}

func (r *workloadIdentityResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	planOrganization(ctx, r.data, req, resp, "identity_id")
	if req.Plan.Raw.IsNull() || resp.Diagnostics.HasError() {
		return
	}
	var cfg workloadIdentityModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	set := func(name string, v any) { resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root(name), v)...) }
	if cfg.Preset.IsNull() {
		// Raw conditions: nothing is left for AuthProxy to fill in.
		set("variant", types.StringNull())
		set("rules", types.ListValueMust(types.ObjectType{AttrTypes: identityRuleAttrTypes}, []attr.Value{}))
		if cfg.Claims.IsNull() {
			set("claims", types.MapValueMust(types.StringType, map[string]attr.Value{}))
		}
	}
	if req.State.Raw.IsNull() {
		return
	}
	var state workloadIdentityModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if by := state.replacedBy(&cfg); by != "" {
		resp.RequiresReplace = append(resp.RequiresReplace, path.Root(by))
		set("id", types.StringUnknown())
		set("identity_id", types.StringUnknown())
		if cfg.Preset.IsNull() {
			return
		}
		set("issuer", types.StringUnknown())
		set("claims", types.MapUnknown(types.StringType))
		set("rules", types.ListUnknown(types.ObjectType{AttrTypes: identityRuleAttrTypes}))
		if cfg.Audience.IsNull() {
			set("audience", types.StringUnknown())
		}
		if cfg.Variant.IsNull() {
			set("variant", types.StringUnknown())
		}
	}
}

func stringMap(in map[string]string) types.Map {
	out := map[string]attr.Value{}
	for k, v := range in {
		out[k] = types.StringValue(v)
	}
	return types.MapValueMust(types.StringType, out)
}

// optMap: null when empty, for a map a configuration leaves out.
func optMap(in map[string]string) types.Map {
	if len(in) == 0 {
		return types.MapNull(types.StringType)
	}
	return stringMap(in)
}

// fromView copies what AuthProxy holds. The preset is AuthProxy's reading of the conditions, which is missing while presets
// are off: it fills the attributes only after an import, and else the configured ones stay (nothing can edit them).
func (m *workloadIdentityModel) fromView(org, sa string, v workloadIdentityView, imported bool) error {
	m.Organization, m.ServiceAccount, m.IdentityID = types.StringValue(org), types.StringValue(sa), types.StringValue(v.ID)
	m.ID = types.StringValue(org + "/" + sa + "/" + v.ID)
	m.Name, m.Issuer, m.Audience = types.StringValue(v.Name), types.StringValue(v.Issuer), types.StringValue(v.Audience)
	m.Scopes, m.Enabled = types.StringValue(v.Scopes), types.BoolValue(v.Enabled)
	if imported {
		m.Preset, m.Variant = types.StringNull(), types.StringNull()
		m.Params, m.Fields = types.MapNull(types.StringType), types.MapNull(types.StringType)
		if v.Preset != nil {
			m.Preset, m.Variant = types.StringValue(v.Preset.ID), types.StringValue(v.Preset.Issuer)
			m.Params, m.Fields = optMap(v.Preset.Params), optMap(v.Preset.Fields)
		}
	} else if m.Variant.IsUnknown() {
		m.Variant = types.StringNull()
		if v.Preset != nil {
			m.Variant = types.StringValue(v.Preset.Issuer)
		}
	}
	m.SubjectPattern = optString(v.SubjectPattern)
	if !m.Preset.IsNull() {
		// A preset has no subject_pattern of its own to configure; its conditions are claims and rules.
		m.SubjectPattern = types.StringNull()
	}
	held := map[string]string{}
	if v.ClaimMatch != nil && *v.ClaimMatch != "" {
		if err := json.Unmarshal([]byte(*v.ClaimMatch), &held); err != nil {
			return fmt.Errorf("the identity's claim conditions can't be read: %w", err)
		}
	}
	for k := range held {
		if strings.HasPrefix(strings.ToLower(k), reservedClaimPrefix) {
			delete(held, k)
		}
	}
	m.Claims = stringMap(held)
	rules := []attr.Value{}
	for _, rule := range v.ClaimRules {
		rules = append(rules, types.ObjectValueMust(identityRuleAttrTypes, map[string]attr.Value{"path": stringList(rule.Path), "any_of": stringList(rule.AnyOf)}))
	}
	m.Rules = types.ListValueMust(types.ObjectType{AttrTypes: identityRuleAttrTypes}, rules)
	return nil
}

func (m *workloadIdentityModel) body(ctx context.Context, diags *diag.Diagnostics) map[string]any {
	b := map[string]any{"name": m.Name.ValueString(), "scopes": m.Scopes.ValueString()}
	text := func(key string, v types.String) {
		if known(v) {
			b[key] = v.ValueString()
		}
	}
	mapOf := func(v types.Map) map[string]string {
		out := map[string]string{}
		if known(v) {
			diags.Append(v.ElementsAs(ctx, &out, false)...)
		}
		return out
	}
	text("audience", m.Audience)
	if !m.Preset.IsNull() {
		text("preset", m.Preset)
		text("variant", m.Variant)
		b["fields"] = mapOf(m.Fields)
		if p := mapOf(m.Params); len(p) > 0 {
			b["params"] = p
		}
		if m.AcknowledgeTenantWide.ValueBool() {
			b["acknowledgeTenantWide"] = true
		}
		return b
	}
	text("issuer", m.Issuer)
	text("subjectPattern", m.SubjectPattern)
	var lines []string
	for k, v := range mapOf(m.Claims) {
		lines = append(lines, k+"="+v)
	}
	if len(lines) > 0 {
		b["claimMatch"] = strings.Join(lines, "\n")
	}
	return b
}

func (r *workloadIdentityResource) path(org, sa string, rest ...string) string {
	return client.Path(append([]string{"api", org, "service-accounts", sa}, rest...)...)
}

// find: the identity in its account's view; nil when it was revoked (AuthProxy no longer lists it) or the account is gone.
func (r *workloadIdentityResource) find(ctx context.Context, org, sa, id string) (*workloadIdentityView, error) {
	var out workloadIdentitiesEnvelope
	err := r.data.client.Do(ctx, http.MethodGet, r.path(org, sa), nil, nil, &out)
	if client.IsNotFound(err) {
		return nil, goneOrError(ctx, r.data.client, org, "service-accounts", err)
	}
	if err != nil {
		return nil, err
	}
	for _, v := range out.ServiceAccount.FederatedCredentials {
		if v.ID == id {
			return &v, nil
		}
	}
	return nil, nil
}

func (r *workloadIdentityResource) toggle(ctx context.Context, org, sa, id string, enabled bool) error {
	return r.data.client.Do(ctx, http.MethodPost, r.path(org, sa, "federated-identities", "toggle"), nil, map[string]any{"id": id, "enabled": enabled}, nil)
}

func (r *workloadIdentityResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan workloadIdentityModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	org, sa := plan.Organization.ValueString(), plan.ServiceAccount.ValueString()
	body := plan.body(ctx, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	var out struct {
		Identity struct {
			ID string `json:"id"`
		} `json:"identity"`
		Warnings []struct {
			Message string `json:"message"`
		} `json:"warnings"`
	}
	const action = "Could not add the workload identity"
	if err := r.data.client.Do(ctx, http.MethodPost, r.path(org, sa, "federated-identities"), nil, body, &out); err != nil {
		if strings.Contains(err.Error(), "acknowledge.tenantWide") {
			err = fmt.Errorf("%w In Terraform: acknowledge_tenant_wide = true confirms it", err)
		}
		addError(&resp.Diagnostics, action, err)
		return
	}
	id := out.Identity.ID
	for _, w := range out.Warnings {
		resp.Diagnostics.AddWarning("Workload identity "+plan.Name.ValueString(), w.Message)
	}
	// From here on it exists: whatever fails, state knows its id, so that the next apply replaces it (and a destroy revokes it).
	enabled := plan.Enabled.ValueBool()
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("organization"), org)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("service_account"), sa)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("name"), plan.Name)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("identity_id"), id)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), org+"/"+sa+"/"+id)...)
	resp.Diagnostics.Append(r.setIdentity(ctx, resp.Identity, org, sa, id)...)
	if !enabled {
		if err := r.toggle(ctx, org, sa, id, false); err != nil {
			addError(&resp.Diagnostics, "The workload identity was added, but could not be turned off (it is on)", err)
			return
		}
	}
	v, err := r.find(ctx, org, sa, id)
	if err == nil && v == nil {
		err = fmt.Errorf("AuthProxy no longer lists the identity it just added (%s)", id)
	}
	if err == nil {
		err = plan.fromView(org, sa, *v, false)
	}
	if err != nil {
		addError(&resp.Diagnostics, "The workload identity was added, but could not be read back", err)
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

type identitySetter interface {
	Set(ctx context.Context, val any) diag.Diagnostics
}

func (r *workloadIdentityResource) setIdentity(ctx context.Context, to identitySetter, org, sa, id string) diag.Diagnostics {
	return to.Set(ctx, workloadIdentityIdentity{Organization: types.StringValue(org), ServiceAccount: types.StringValue(sa), IdentityID: types.StringValue(id)})
}

func (r *workloadIdentityResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state workloadIdentityModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	org, sa, id := state.Organization.ValueString(), state.ServiceAccount.ValueString(), state.IdentityID.ValueString()
	v, err := r.find(ctx, org, sa, id)
	if err == nil && v == nil {
		removeGone(ctx, resp, map[string]string{"organization": org, "service_account": sa, "identity_id": id})
		return
	}
	if err == nil {
		err = state.fromView(org, sa, *v, state.Issuer.IsNull()) // an import, or a create that failed halfway, knows only the ids
	}
	if err != nil {
		addError(&resp.Diagnostics, "Could not read the workload identity", err)
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
	resp.Diagnostics.Append(r.setIdentity(ctx, resp.Identity, org, sa, id)...)
}

// Update: `enabled`, the only thing AuthProxy changes in place. The wanted state is named, so a repeated call is harmless,
// and nobody's change can be undone unseen: a switch that isn't as in the state already is as planned.
func (r *workloadIdentityResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state workloadIdentityModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	org, sa, id := state.Organization.ValueString(), state.ServiceAccount.ValueString(), state.IdentityID.ValueString()
	if !plan.Enabled.Equal(state.Enabled) {
		if err := r.toggle(ctx, org, sa, id, plan.Enabled.ValueBool()); err != nil {
			addError(&resp.Diagnostics, "Could not turn the workload identity on or off", err)
			return
		}
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
	resp.Diagnostics.Append(r.setIdentity(ctx, resp.Identity, org, sa, id)...)
}

func (r *workloadIdentityResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state workloadIdentityModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	org, sa := state.Organization.ValueString(), state.ServiceAccount.ValueString()
	err := r.data.client.Do(ctx, http.MethodPost, r.path(org, sa, "federated-identities", "revoke"), nil, map[string]any{"id": state.IdentityID.ValueString()}, nil)
	if client.IsNotFound(err) {
		err = goneOrError(ctx, r.data.client, org, "service-accounts", err)
	}
	if err != nil {
		addError(&resp.Diagnostics, "Could not revoke the workload identity", err)
	}
}

func (r *workloadIdentityResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	var org, sa, id string
	if req.ID != "" {
		parts := strings.Split(req.ID, "/")
		if len(parts) != 3 {
			resp.Diagnostics.AddError("Invalid import id", fmt.Sprintf("Expected <organization>/<service account>/<identity id>, got %q.", req.ID))
			return
		}
		org, sa, id = parts[0], parts[1], parts[2]
	} else {
		var i workloadIdentityIdentity
		resp.Diagnostics.Append(req.Identity.Get(ctx, &i)...)
		if resp.Diagnostics.HasError() {
			return
		}
		org, sa, id = i.Organization.ValueString(), i.ServiceAccount.ValueString(), i.IdentityID.ValueString()
	}
	if !slugRE.MatchString(org) || !slugRE.MatchString(sa) || id == "" {
		resp.Diagnostics.AddError("Invalid import id", fmt.Sprintf("%q and %q must be slugs, followed by the identity's id.", org, sa))
		return
	}
	for name, v := range map[string]string{"organization": org, "service_account": sa, "identity_id": id, "id": org + "/" + sa + "/" + id} {
		resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root(name), v)...)
	}
	resp.Diagnostics.Append(r.setIdentity(ctx, resp.Identity, org, sa, id)...)
}
