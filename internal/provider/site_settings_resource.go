package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/identityschema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"

	"github.com/getauthproxy/terraform-provider-authproxy/internal/client"
)

// Site settings that AuthProxy checks against the site's attachments, so they can't live on authproxy_site (ADR-067
// §16 "Settings that depend on attachments are their own resources"): authproxy_site_backend_auth
// (sites_update_backend_auth) and authproxy_site_code_mode (sites_update_code_mode). One of each per site, keyed by
// the site (id `<organization>/<site>`); they make the attachments they need their dependencies. Create adopts what the
// site holds (no "already set" error: every site has a backend authentication and a Code Mode policy), Read is the
// site's view, and destroy puts the site's default back for that setting: backend authentication `none`, Code Mode
// `off`.

// siteSettingBase: the organization / site / id plumbing both resources share.
type siteSettingBase struct {
	data     *providerData
	typeName string // after "authproxy_"
	segment  string // the PATCH path under sites/<site>/
	what     string // for error summaries ("backend authentication")
}

func (b *siteSettingBase) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_" + b.typeName
}

func (b *siteSettingBase) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if data := configureData(req, resp); data != nil {
		b.data = data
	}
}

func (b *siteSettingBase) IdentitySchema(_ context.Context, _ resource.IdentitySchemaRequest, resp *resource.IdentitySchemaResponse) {
	resp.IdentitySchema = identityschema.Schema{Attributes: map[string]identityschema.Attribute{
		"organization": identityschema.StringAttribute{RequiredForImport: true, Description: "The organization's slug."},
		"site":         identityschema.StringAttribute{RequiredForImport: true, Description: "The site's slug."},
	}}
}

func (b *siteSettingBase) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	planOrganization(ctx, b.data, req, resp)
}

// keyAttributes: id, organization and site (a change of either replaces the resource: the old site goes back to its
// default).
func (b *siteSettingBase) keyAttributes() map[string]schema.Attribute {
	replace := []planmodifier.String{stringplanmodifier.RequiresReplace(), stringplanmodifier.UseStateForUnknown()}
	return map[string]schema.Attribute{
		"id": schema.StringAttribute{Computed: true, PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			MarkdownDescription: "`<organization>/<site>`, also the import id."},
		"organization": schema.StringAttribute{Optional: true, Computed: true, PlanModifiers: replace,
			Validators:          []validator.String{slugValue()},
			MarkdownDescription: "The organization's slug; the provider's `organization` when not set."},
		"site": schema.StringAttribute{Required: true, PlanModifiers: replace, Validators: []validator.String{slugValue()},
			MarkdownDescription: "The site's slug (one of these resources per site). Changing it puts the old site back to the default."},
	}
}

func (b *siteSettingBase) keys(ctx context.Context, src getter) (org, site string, diags diag.Diagnostics) {
	var o, s types.String
	diags.Append(src.GetAttribute(ctx, path.Root("organization"), &o)...)
	diags.Append(src.GetAttribute(ctx, path.Root("site"), &s)...)
	return o.ValueString(), s.ValueString(), diags
}

func (b *siteSettingBase) setKeys(ctx context.Context, st *tfsdk.State, id *tfsdk.ResourceIdentity, org, site string) diag.Diagnostics {
	var diags diag.Diagnostics
	diags.Append(st.SetAttribute(ctx, path.Root("organization"), org)...)
	diags.Append(st.SetAttribute(ctx, path.Root("site"), site)...)
	diags.Append(st.SetAttribute(ctx, path.Root("id"), org+"/"+site)...)
	diags.Append(id.SetAttribute(ctx, path.Root("organization"), org)...)
	diags.Append(id.SetAttribute(ctx, path.Root("site"), site)...)
	return diags
}

// readSite: the site's view, or nil when the site is gone (an organization out of sight is an error).
func (b *siteSettingBase) readSite(ctx context.Context, org, site string) (*siteView, error) {
	var out siteEnvelopeFull
	err := b.data.client.Do(ctx, http.MethodGet, client.Path("api", org, "sites", site), nil, nil, &out)
	if client.IsNotFound(err) {
		return nil, goneOrError(ctx, b.data.client, org, orgProbe, err)
	}
	if err != nil {
		return nil, err
	}
	return &out.Site, nil
}

// unchanged: reads the site right before an update and lets check compare it with the state (these settings have no
// version in the API); false when the update must not go on (the error added).
func (b *siteSettingBase) unchanged(ctx context.Context, diags *diag.Diagnostics, org, site string, check func(siteView) error) bool {
	view, err := b.readSite(ctx, org, site)
	switch {
	case err != nil:
	case view == nil:
		err = fmt.Errorf("the site %q no longer exists: run `terraform plan` again", site)
	default:
		err = check(*view)
	}
	if err != nil {
		addError(diags, "Could not update the site's "+b.what, err)
		return false
	}
	return true
}

// write: the PATCH; the site's view it answers with.
func (b *siteSettingBase) write(ctx context.Context, org, site string, body map[string]any) (siteView, error) {
	var out siteEnvelopeFull
	err := b.data.client.Do(ctx, http.MethodPatch, client.Path("api", org, "sites", site, b.segment), nil, body, &out)
	return out.Site, err
}

// reset: the destroy's write (the site's default back); a site already gone is fine.
func (b *siteSettingBase) reset(ctx context.Context, diags *diag.Diagnostics, org, site string, body map[string]any) {
	_, err := b.write(ctx, org, site, body)
	if client.IsNotFound(err) {
		err = goneOrError(ctx, b.data.client, org, orgProbe, err)
	}
	if err != nil {
		addError(diags, "Could not reset the site's "+b.what, err)
	}
}

func (b *siteSettingBase) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	var org, site string
	if req.ID != "" {
		parts := strings.Split(req.ID, "/")
		if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
			resp.Diagnostics.AddError("Invalid import id", fmt.Sprintf("Expected <organization>/<site>, got %q.", req.ID))
			return
		}
		org, site = parts[0], parts[1]
	} else {
		var o, s types.String
		resp.Diagnostics.Append(req.Identity.GetAttribute(ctx, path.Root("organization"), &o)...)
		resp.Diagnostics.Append(req.Identity.GetAttribute(ctx, path.Root("site"), &s)...)
		if resp.Diagnostics.HasError() {
			return
		}
		org, site = o.ValueString(), s.ValueString()
	}
	if !slugRE.MatchString(org) || !slugRE.MatchString(site) {
		resp.Diagnostics.AddError("Invalid import id", fmt.Sprintf("%q and %q must be slugs.", org, site))
		return
	}
	resp.Diagnostics.Append(b.setKeys(ctx, &resp.State, resp.Identity, org, site)...)
}

// ---------------------------------------------------------------------------------------------------------------------
// authproxy_site_backend_auth

type siteBackendAuthResource struct{ siteSettingBase }

func newSiteBackendAuthResource() resource.Resource {
	return &siteBackendAuthResource{siteSettingBase{typeName: "site_backend_auth", segment: "backend-auth", what: "backend authentication"}}
}

var (
	_ resource.ResourceWithConfigure      = (*siteBackendAuthResource)(nil)
	_ resource.ResourceWithImportState    = (*siteBackendAuthResource)(nil)
	_ resource.ResourceWithIdentity       = (*siteBackendAuthResource)(nil)
	_ resource.ResourceWithModifyPlan     = (*siteBackendAuthResource)(nil)
	_ resource.ResourceWithValidateConfig = (*siteBackendAuthResource)(nil)
)

type siteBackendAuthModel struct {
	ID            types.String `tfsdk:"id"`
	Organization  types.String `tfsdk:"organization"`
	Site          types.String `tfsdk:"site"`
	Method        types.String `tfsdk:"method"`
	HeaderName    types.String `tfsdk:"header_name"`
	RotateVersion types.Int64  `tfsdk:"rotate_version"`
	TokenExchange types.Object `tfsdk:"token_exchange"`
}

func (r *siteBackendAuthResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	attrs := r.keyAttributes()
	attrs["method"] = schema.StringAttribute{Required: true, Validators: []validator.String{oneOf("none", "shared_secret", "token_exchange")},
		MarkdownDescription: "How AuthProxy authenticates to the site's backend: `none` (no credential), `shared_secret` " +
			"(the site's origin secret in a header), or `token_exchange` (per request, a token the organization's identity " +
			"provider issues for that user and this backend)."}
	attrs["header_name"] = schema.StringAttribute{Optional: true, Validators: []validator.String{matches(headerNameRE, "an HTTP header name")},
		MarkdownDescription: "`shared_secret`: the header carrying the secret (`X-AuthProxy-Secret` when not set)."}
	attrs["rotate_version"] = schema.Int64Attribute{Optional: true,
		MarkdownDescription: "`shared_secret`: a counter you bump to rotate the site's secret. Adding the resource (or importing it) " +
			"never rotates: the value is recorded as the baseline, and each later change mints a new secret (the plan warns). " +
			"The secret is never in Terraform's state: read it on the site's Backend settings page in the dashboard (Reveal) " +
			"and configure the backend with it; the old one stops at once. A change while the method isn't `shared_secret` " +
			"does nothing, and switching to `shared_secret` later doesn't rotate either."}
	attrs["token_exchange"] = exchangeTargetAttribute("`token_exchange`: what to ask the identity provider for. With "+
		"`subject = \"idp_token\"`, the identity provider must keep users' tokens and be attached to the site for sign-in: make "+
		"this resource depend on that `authproxy_site_identity_provider`.", "backend")
	resp.Schema = schema.Schema{
		MarkdownDescription: "How AuthProxy authenticates to a site's backend (one per site). Create adopts what the site holds (a " +
			"new site sends the organization's origin secret, `shared_secret`); destroy sets the method to `none`, so the " +
			"backend then gets no origin credential from AuthProxy. A site's `backend_auth_method` shows the method read only.",
		Attributes: attrs,
	}
}

func (r *siteBackendAuthResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var c siteBackendAuthModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &c)...)
	if resp.Diagnostics.HasError() || c.Method.IsUnknown() {
		return
	}
	method := c.Method.ValueString()
	if isSet(c.HeaderName) && method != "shared_secret" {
		resp.Diagnostics.AddAttributeError(path.Root("header_name"), "Invalid configuration", `header_name is for method "shared_secret"`)
	}
	if (method == "token_exchange") != isSet(c.TokenExchange) {
		resp.Diagnostics.AddAttributeError(path.Root("token_exchange"), "Invalid configuration",
			`the token_exchange block goes with method "token_exchange" (and only with it)`)
	}
	if isKnown(c.TokenExchange) {
		var te exchangeTargetModel
		resp.Diagnostics.Append(c.TokenExchange.As(ctx, &te, basetypes.ObjectAsOptions{})...)
		checkExchangeTarget(&te, &resp.Diagnostics)
	}
}

// body: the write of the planned method; rotate asks for a new shared secret.
func (m *siteBackendAuthModel) body(ctx context.Context, rotate bool) (map[string]any, diag.Diagnostics) {
	var diags diag.Diagnostics
	method := m.Method.ValueString()
	b := map[string]any{"method": method}
	switch method {
	case "shared_secret":
		config := map[string]any{}
		if isKnown(m.HeaderName) {
			config["headerName"] = m.HeaderName.ValueString()
		}
		b["config"] = config
		if rotate {
			b["rotate"] = true
		}
	case "token_exchange":
		t, d := exchangeTargetBody(ctx, m.TokenExchange)
		diags.Append(d...)
		b["config"] = t
	}
	return b, diags
}

// fromView: the method and its settings as the site holds them (rotate_version stays as it was).
func (m *siteBackendAuthModel) fromView(v siteView) {
	m.Method = types.StringValue(v.BackendAuthMethod)
	m.HeaderName = types.StringNull()
	m.TokenExchange = types.ObjectNull(exchangeTargetAttrTypes)
	switch v.BackendAuthMethod {
	case "shared_secret":
		if h, ok := v.BackendAuthConfig["headerName"].(string); ok && h != "" {
			m.HeaderName = types.StringValue(h)
		}
	case "token_exchange":
		raw, _ := json.Marshal(v.BackendAuthConfig)
		var te exchangeTargetView
		if json.Unmarshal(raw, &te) == nil && te.IdentityProvider != "" {
			m.TokenExchange = exchangeTargetValue(&te)
		}
	}
}

// backendAuthError: AuthProxy's refusal, with what to do in Terraform.
func backendAuthError(err error) error {
	var apiErr *client.APIError
	if !errors.As(err, &apiErr) {
		return err
	}
	switch apiErr.Code {
	case "token_exchange_unavailable":
		return fmt.Errorf("%w. In Terraform: attach the identity provider with an `authproxy_site_identity_provider` and make "+
			"this resource depend on it (reference it, or `depends_on`)", err)
	case "public_path_token_exchange":
		return fmt.Errorf("%w. In Terraform: remove the public path_rules on authproxy_site first, in an earlier apply, then "+
			"switch to token_exchange", err)
	}
	return err
}

// noBaselineKey: private state set by an import. The imported state has no rotate_version, so the first apply records
// the configured one as the baseline instead of reading it as a bump (#13 review R1).
const noBaselineKey = "rotate_version_no_baseline"

// rotates: whether this update mints a new shared secret. Only a change of rotate_version on an existing baseline does:
// never a create (it adopts the site, ADR-067 §16 / #13 review R2), never the first apply after an import.
func rotates(ctx context.Context, private privateGetter, plan, state siteBackendAuthModel) bool {
	if plan.Method.ValueString() != "shared_secret" || !isKnown(plan.RotateVersion) || plan.RotateVersion.Equal(state.RotateVersion) {
		return false
	}
	if state.RotateVersion.IsNull() && private != nil {
		if v, _ := private.GetKey(ctx, noBaselineKey); len(v) > 0 {
			return false
		}
	}
	return true
}

// ModifyPlan: the organization, and warnings for what an apply does to the backend: a minted secret (the backend's
// current one stops matching), or a site left with no origin credential (destroy, or a move to another site).
func (r *siteBackendAuthResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	r.siteSettingBase.ModifyPlan(ctx, req, resp)
	if req.State.Raw.IsNull() || resp.Diagnostics.HasError() {
		return
	}
	var state siteBackendAuthModel
	if resp.Diagnostics.Append(req.State.Get(ctx, &state)...); resp.Diagnostics.HasError() {
		return
	}
	noCredential := func(site string) {
		if state.Method.ValueString() == "none" {
			return
		}
		resp.Diagnostics.AddWarning("Site "+site+" will send no origin credential",
			fmt.Sprintf("This apply sets the backend authentication of site %q to none: its backend stops receiving its origin "+
				"credential, and if it checks it, it will refuse every request. To stop managing it with Terraform without a "+
				"reset, remove the resource from the configuration with a `removed { from = ... lifecycle { destroy = false } }` block.", site))
	}
	if req.Plan.Raw.IsNull() {
		noCredential(state.Site.ValueString())
		return
	}
	var plan siteBackendAuthModel
	if resp.Diagnostics.Append(resp.Plan.Get(ctx, &plan)...); resp.Diagnostics.HasError() {
		return
	}
	if !plan.Site.IsUnknown() && !plan.Organization.IsUnknown() && (!plan.Site.Equal(state.Site) || !plan.Organization.Equal(state.Organization)) {
		noCredential(state.Site.ValueString())
		return
	}
	if rotates(ctx, req.Private, plan, state) {
		resp.Diagnostics.AddAttributeWarning(path.Root("rotate_version"), "A new origin secret",
			fmt.Sprintf("This apply mints a new origin secret for site %q; the backend's current secret stops matching "+
				"immediately: read the new one in the dashboard (the site's Backend settings, Reveal) and give it to the backend.",
				plan.Site.ValueString()))
	}
}

func (r *siteBackendAuthResource) apply(ctx context.Context, plan *siteBackendAuthModel, rotate bool, st *tfsdk.State,
	id *tfsdk.ResourceIdentity, diags *diag.Diagnostics, summary string) {
	org, site := plan.Organization.ValueString(), plan.Site.ValueString()
	body, d := plan.body(ctx, rotate)
	if diags.Append(d...); diags.HasError() {
		return
	}
	// The answer's revealedCredential (a minted secret) is not read: no secret goes into state (ADR-067 Q4).
	view, err := r.write(ctx, org, site, body)
	if err != nil {
		addError(diags, summary, backendAuthError(err))
		return
	}
	plan.fromView(view)
	plan.ID = types.StringValue(org + "/" + site)
	diags.Append(st.Set(ctx, plan)...)
	diags.Append(r.setKeys(ctx, st, id, org, site)...)
}

func (r *siteBackendAuthResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan siteBackendAuthModel
	if resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...); resp.Diagnostics.HasError() {
		return
	}
	// Never a rotation: creating the resource adopts the site's current secret; rotate_version is the baseline.
	r.apply(ctx, &plan, false, &resp.State, resp.Identity, &resp.Diagnostics, "Could not set the backend authentication")
}

func (r *siteBackendAuthResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state siteBackendAuthModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if !r.unchanged(ctx, &resp.Diagnostics, plan.Organization.ValueString(), plan.Site.ValueString(), func(v siteView) error {
		now := state
		now.fromView(v)
		return changedAttributes([]attributeValues{{"method", state.Method, now.Method, plan.Method},
			{"header_name", state.HeaderName, now.HeaderName, plan.HeaderName},
			{"token_exchange", state.TokenExchange, now.TokenExchange, plan.TokenExchange}})
	}) {
		return
	}
	r.apply(ctx, &plan, rotates(ctx, req.Private, plan, state), &resp.State, resp.Identity, &resp.Diagnostics, "Could not update the backend authentication")
	if !resp.Diagnostics.HasError() && isKnown(plan.RotateVersion) {
		resp.Diagnostics.Append(resp.Private.SetKey(ctx, noBaselineKey, nil)...) // the baseline is recorded now
	}
}

func (r *siteBackendAuthResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state siteBackendAuthModel
	if resp.Diagnostics.Append(req.State.Get(ctx, &state)...); resp.Diagnostics.HasError() {
		return
	}
	org, site := state.Organization.ValueString(), state.Site.ValueString()
	view, err := r.readSite(ctx, org, site)
	if err != nil {
		addError(&resp.Diagnostics, "Could not read the backend authentication", err)
		return
	}
	if view == nil {
		removeGone(ctx, resp, map[string]string{"organization": org, "site": site}) // the site is gone, and its settings with it
		return
	}
	state.fromView(*view)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
	resp.Diagnostics.Append(r.setKeys(ctx, &resp.State, resp.Identity, org, site)...)
}

func (r *siteBackendAuthResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	org, site, d := r.keys(ctx, req.State)
	if resp.Diagnostics.Append(d...); resp.Diagnostics.HasError() {
		return
	}
	r.reset(ctx, &resp.Diagnostics, org, site, map[string]any{"method": "none"})
}

func (r *siteBackendAuthResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	r.siteSettingBase.ImportState(ctx, req, resp)
	if !resp.Diagnostics.HasError() {
		resp.Diagnostics.Append(resp.Private.SetKey(ctx, noBaselineKey, []byte(`{"imported":true}`))...)
	}
}

// ---------------------------------------------------------------------------------------------------------------------
// authproxy_site_code_mode

type siteCodeModeResource struct{ siteSettingBase }

func newSiteCodeModeResource() resource.Resource {
	return &siteCodeModeResource{siteSettingBase{typeName: "site_code_mode", segment: "code-mode", what: "Code Mode policy"}}
}

var (
	_ resource.ResourceWithConfigure   = (*siteCodeModeResource)(nil)
	_ resource.ResourceWithImportState = (*siteCodeModeResource)(nil)
	_ resource.ResourceWithIdentity    = (*siteCodeModeResource)(nil)
	_ resource.ResourceWithModifyPlan  = (*siteCodeModeResource)(nil)
)

type siteCodeModeModel struct {
	ID           types.String `tfsdk:"id"`
	Organization types.String `tfsdk:"organization"`
	Site         types.String `tfsdk:"site"`
	CodeMode     types.String `tfsdk:"code_mode"`
}

func (r *siteCodeModeResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	attrs := r.keyAttributes()
	attrs["code_mode"] = schema.StringAttribute{Required: true, Validators: []validator.String{oneOf("off", "opt_in", "default_on", "enforced")},
		MarkdownDescription: "`off`, `opt_in` (Code Mode when the client's MCP URL carries `?codemode=search_and_execute`), " +
			"`default_on` (unless it carries `?codemode=off`) or `enforced` (always). In Code Mode, `tools/list` returns " +
			"`codemode_search` and `codemode_execute`."}
	resp.Schema = schema.Schema{
		MarkdownDescription: "The Code Mode policy of a federated MCP site (one per site). Anything but `off` needs an `mcp` site " +
			"with an MCP server or REST API attached and on (make this resource depend on that `authproxy_site_mcp_server`), " +
			"and an organization where someone has signed in once. Destroy sets it to `off`. A site's `code_mode` shows it read only.",
		Attributes: attrs,
	}
}

// codeModeError: AuthProxy's refusal, with what to do in Terraform.
func codeModeError(err error) error {
	var apiErr *client.APIError
	if !errors.As(err, &apiErr) {
		return err
	}
	switch apiErr.Code {
	case "not_federated":
		return fmt.Errorf("%w. In Terraform: an `authproxy_site` with `site_type = \"mcp\"` and an `authproxy_site_mcp_server` "+
			"(enabled) that this resource depends on (reference it, or `depends_on`)", err)
	case "not_eligible":
		return fmt.Errorf("no user has signed in to this organization yet: Code Mode opens after the first real sign-in to one "+
			"of its sites, or when its limits are raised by hand (%w)", err)
	}
	return err
}

func (r *siteCodeModeResource) apply(ctx context.Context, plan *siteCodeModeModel, st *tfsdk.State, id *tfsdk.ResourceIdentity,
	diags *diag.Diagnostics, summary string) {
	org, site := plan.Organization.ValueString(), plan.Site.ValueString()
	view, err := r.write(ctx, org, site, map[string]any{"codeMode": plan.CodeMode.ValueString()})
	if err != nil {
		addError(diags, summary, codeModeError(err))
		return
	}
	plan.CodeMode = types.StringValue(view.CodeMode)
	plan.ID = types.StringValue(org + "/" + site)
	diags.Append(st.Set(ctx, plan)...)
	diags.Append(r.setKeys(ctx, st, id, org, site)...)
}

func (r *siteCodeModeResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan siteCodeModeModel
	if resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...); resp.Diagnostics.HasError() {
		return
	}
	r.apply(ctx, &plan, &resp.State, resp.Identity, &resp.Diagnostics, "Could not set Code Mode")
}

func (r *siteCodeModeResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state siteCodeModeModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if !r.unchanged(ctx, &resp.Diagnostics, plan.Organization.ValueString(), plan.Site.ValueString(), func(v siteView) error {
		return changedAttributes([]attributeValues{{"code_mode", state.CodeMode, types.StringValue(v.CodeMode), plan.CodeMode}})
	}) {
		return
	}
	r.apply(ctx, &plan, &resp.State, resp.Identity, &resp.Diagnostics, "Could not update Code Mode")
}

func (r *siteCodeModeResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state siteCodeModeModel
	if resp.Diagnostics.Append(req.State.Get(ctx, &state)...); resp.Diagnostics.HasError() {
		return
	}
	org, site := state.Organization.ValueString(), state.Site.ValueString()
	view, err := r.readSite(ctx, org, site)
	if err != nil {
		addError(&resp.Diagnostics, "Could not read Code Mode", err)
		return
	}
	if view == nil {
		removeGone(ctx, resp, map[string]string{"organization": org, "site": site})
		return
	}
	state.CodeMode = types.StringValue(view.CodeMode)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
	resp.Diagnostics.Append(r.setKeys(ctx, &resp.State, resp.Identity, org, site)...)
}

func (r *siteCodeModeResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	org, site, d := r.keys(ctx, req.State)
	if resp.Diagnostics.Append(d...); resp.Diagnostics.HasError() {
		return
	}
	r.reset(ctx, &resp.Diagnostics, org, site, map[string]any{"codeMode": "off"})
}
