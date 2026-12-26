package provider

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/setdefault"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/getauthproxy/terraform-provider-authproxy/internal/client"
)

// Parts of a site with a read and a write of their own, at most one per site: authproxy_site_branding (ADR-084),
// authproxy_site_sign_in_page (ADR-087) and authproxy_site_event_webhooks (ADR-083). They are resources and not attributes
// of authproxy_site because each needs something first (a deployed page, attached servers), and a site whose create fails
// half-way is deleted.
//
// Unlike the settings every site has (site_settings_resource.go), a site starts without them: a create that finds one made
// in the dashboard stops and names the import, and destroy removes it.

// readPart: GET of the part into out; false when the site is gone (an organization out of sight is an error).
func (b *siteSettingBase) readPart(ctx context.Context, org, site string, out any) (bool, error) {
	err := b.data.client.Do(ctx, http.MethodGet, client.Path("api", org, "sites", site, b.segment), nil, nil, out)
	if client.IsNotFound(err) {
		return false, goneOrError(ctx, b.data.client, org, orgProbe, err)
	}
	return err == nil, err
}

func (b *siteSettingBase) patchPart(ctx context.Context, org, site string, body map[string]any, out any) error {
	return b.data.client.Do(ctx, http.MethodPatch, client.Path("api", org, "sites", site, b.segment), nil, body, out)
}

// resetPart: the destroy's write; a site already gone took the part with it.
func (b *siteSettingBase) resetPart(ctx context.Context, diags *diag.Diagnostics, org, site string, body map[string]any) {
	err := b.patchPart(ctx, org, site, body, nil)
	if client.IsNotFound(err) {
		err = goneOrError(ctx, b.data.client, org, orgProbe, err)
	}
	if err != nil {
		addError(diags, "Could not remove the site's "+b.what, err)
	}
}

// alreadyThere: the refusal of a create that would overwrite what somebody set outside Terraform.
func (b *siteSettingBase) alreadyThere(diags *diag.Diagnostics, id string) {
	diags.AddError("Already set", fmt.Sprintf("This site already has a %s, made outside Terraform or by another resource; creating this "+
		"one would overwrite it. Import it to manage it here: terraform import <address> %s. (A `-replace` or taint with "+
		"create_before_destroy also lands here: replace it without.)", b.what, id))
}

func siteGone(site string) error {
	return fmt.Errorf("the site %q doesn't exist (any more): run `terraform plan` again", site)
}

// ---------------------------------------------------------------------------------------------------------------------
// authproxy_site_branding

type siteBrandingResource struct{ siteSettingBase }

func newSiteBrandingResource() resource.Resource {
	return &siteBrandingResource{siteSettingBase{typeName: "site_branding", segment: "branding", what: "branding"}}
}

var (
	_ resource.ResourceWithConfigure      = (*siteBrandingResource)(nil)
	_ resource.ResourceWithImportState    = (*siteBrandingResource)(nil)
	_ resource.ResourceWithIdentity       = (*siteBrandingResource)(nil)
	_ resource.ResourceWithModifyPlan     = (*siteBrandingResource)(nil)
	_ resource.ResourceWithValidateConfig = (*siteBrandingResource)(nil)
)

type siteBrandingModel struct {
	ID           types.String `tfsdk:"id"`
	Organization types.String `tfsdk:"organization"`
	Site         types.String `tfsdk:"site"`
	Name         types.String `tfsdk:"name"`
	Accent       types.String `tfsdk:"accent"`
	Logo         types.String `tfsdk:"logo"`
	LogoPath     types.String `tfsdk:"logo_path"`
	Blocked      types.Bool   `tfsdk:"blocked"`
}

type brandingView struct {
	Name   *string `json:"name"`
	Accent *string `json:"accent"`
	Logo   *struct {
		Path string `json:"path"`
	} `json:"logo"`
	Blocked   bool    `json:"blocked"`
	UpdatedAt *string `json:"updatedAt"`
}

type brandingEnvelope struct {
	Branding brandingView `json:"branding"`
}

var (
	accentRE = regexp.MustCompile(`^#[0-9a-f]{6}$`)
	base64RE = regexp.MustCompile(`^[A-Za-z0-9+/]+={0,2}$`)
)

// brandName: at most 40 characters, one line, single spaces (AuthProxy joins several).
func brandName() stringRule {
	return stringRule{desc: "a name of at most 40 characters", check: func(v string) string {
		switch {
		case v == "" || len([]rune(v)) > 40:
			return "must be 1-40 characters"
		case jsTrim(v) != v || strings.Contains(v, "  ") || strings.ContainsAny(v, "\n\t"):
			return "must be one line, without spaces around it or several in a row"
		}
		return ""
	}}
}

func (r *siteBrandingResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	attrs := r.keyAttributes()
	attrs["name"] = schema.StringAttribute{Optional: true, Validators: []validator.String{brandName()},
		MarkdownDescription: "The name above the sign-in buttons, 40 characters at most; the site's own name when not set."}
	attrs["accent"] = schema.StringAttribute{Optional: true, Validators: []validator.String{matches(accentRE, "a colour like #1a73e8, in lowercase")},
		MarkdownDescription: "One colour, as `#rrggbb` in lowercase; AuthProxy's when not set."}
	attrs["logo"] = schema.StringAttribute{Optional: true, Validators: []validator.String{matches(base64RE, "a PNG file in base64: filebase64(\"logo.png\")")},
		MarkdownDescription: "A PNG file in base64, `filebase64(\"${path.module}/logo.png\")`: at most 64 KB, 16 to 512 pixels a side."}
	attrs["logo_path"] = schema.StringAttribute{Computed: true, MarkdownDescription: "Where the logo is served, on the site's own address."}
	attrs["blocked"] = schema.BoolAttribute{Computed: true, MarkdownDescription: "True when AuthProxy turned the branding off."}
	resp.Schema = schema.Schema{
		MarkdownDescription: "Your name, logo and colour on a site's sign-in, access-denied and error pages (one per site; owners and " +
			"admins). The pages still show the site's address and that AuthProxy hasn't checked the name and the logo.",
		Attributes: attrs,
	}
}

func (r *siteBrandingResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var c siteBrandingModel
	if resp.Diagnostics.Append(req.Config.Get(ctx, &c)...); resp.Diagnostics.HasError() {
		return
	}
	if c.Name.IsNull() && c.Accent.IsNull() && c.Logo.IsNull() {
		resp.Diagnostics.AddError("Nothing to brand", "Set at least one of name, accent and logo; without any, leave the resource out.")
	}
}

// fromView: what AuthProxy holds. It never gives the picture back: the logo in state stays while its address does, and is
// forgotten when somebody changed or removed it, so the next plan sends it again.
func (m *siteBrandingModel) fromView(v brandingView) {
	m.Name, m.Accent = optStr(v.Name), optStr(v.Accent)
	now := types.StringNull()
	if v.Logo != nil {
		now = types.StringValue(v.Logo.Path)
	}
	if !now.Equal(m.LogoPath) {
		m.Logo = types.StringNull()
	}
	m.LogoPath, m.Blocked = now, types.BoolValue(v.Blocked)
}

func (m siteBrandingModel) body(withLogo bool) map[string]any {
	b := map[string]any{"name": nullable(m.Name), "accent": nullable(m.Accent)}
	if withLogo {
		b["logo"] = nullable(m.Logo)
	}
	return b
}

func (r *siteBrandingResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	r.siteSettingBase.ModifyPlan(ctx, req, resp)
	if req.State.Raw.IsNull() || req.Plan.Raw.IsNull() || resp.Diagnostics.HasError() {
		return
	}
	var plan, state siteBrandingModel
	resp.Diagnostics.Append(resp.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() || !plan.Site.Equal(state.Site) || !plan.Organization.Equal(state.Organization) {
		return
	}
	plan.Blocked = state.Blocked
	switch {
	case plan.Logo.IsNull():
		plan.LogoPath = types.StringNull() // also one that somebody added in the dashboard: shown as removed
	case plan.Logo.Equal(state.Logo):
		plan.LogoPath = state.LogoPath
	}
	if state.Blocked.ValueBool() {
		resp.Diagnostics.AddWarning("Branding turned off by AuthProxy", "AuthProxy turned this site's name, logo and colour off: visitors "+
			"see AuthProxy's own pages, and only removing them is accepted. Write to support to have it looked at.")
	}
	resp.Diagnostics.Append(resp.Plan.Set(ctx, &plan)...)
}

// logoLock: AuthProxy checks one logo per organization every few seconds and answers 429 in between; the client waits, but
// only for one at a time.
func logoLock(org string) func() { return lockSite(org, "*logo") }

func (r *siteBrandingResource) write(ctx context.Context, plan *siteBrandingModel, withLogo bool) (*string, error) {
	org, site := plan.Organization.ValueString(), plan.Site.ValueString()
	if withLogo && known(plan.Logo) {
		defer logoLock(org)()
	}
	var out brandingEnvelope
	if err := r.patchPart(ctx, org, site, plan.body(withLogo), &out); err != nil {
		return nil, err
	}
	logo := plan.Logo
	plan.fromView(out.Branding)
	plan.Logo = logo
	plan.ID = types.StringValue(org + "/" + site)
	return out.Branding.UpdatedAt, nil
}

func (r *siteBrandingResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan siteBrandingModel
	if resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...); resp.Diagnostics.HasError() {
		return
	}
	org, site := plan.Organization.ValueString(), plan.Site.ValueString()
	var now brandingEnvelope
	found, err := r.readPart(ctx, org, site, &now)
	if err == nil && !found {
		err = siteGone(site)
	}
	if err != nil {
		addError(&resp.Diagnostics, "Could not set the branding", err)
		return
	}
	if v := now.Branding; v.Name != nil || v.Accent != nil || v.Logo != nil {
		r.alreadyThere(&resp.Diagnostics, org+"/"+site)
		return
	}
	version, err := r.write(ctx, &plan, true)
	if err != nil {
		addError(&resp.Diagnostics, "Could not set the branding", err)
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
	resp.Diagnostics.Append(keepVersion(ctx, resp.Private, version)...)
	resp.Diagnostics.Append(r.setKeys(ctx, &resp.State, resp.Identity, org, site)...)
}

func (r *siteBrandingResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state siteBrandingModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	org, site := plan.Organization.ValueString(), plan.Site.ValueString()
	var now brandingEnvelope
	found, err := r.readPart(ctx, org, site, &now)
	if err == nil && !found {
		err = siteGone(site)
	}
	if err == nil {
		err = sameVersion(ctx, req.Private, now.Branding.UpdatedAt)
	}
	var version *string
	if err == nil {
		version, err = r.write(ctx, &plan, !plan.Logo.Equal(state.Logo) || (plan.Logo.IsNull() && !state.LogoPath.IsNull()))
	}
	if err != nil {
		addError(&resp.Diagnostics, "Could not update the branding", err)
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
	resp.Diagnostics.Append(keepVersion(ctx, resp.Private, version)...)
	resp.Diagnostics.Append(r.setKeys(ctx, &resp.State, resp.Identity, org, site)...)
}

func (r *siteBrandingResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state siteBrandingModel
	if resp.Diagnostics.Append(req.State.Get(ctx, &state)...); resp.Diagnostics.HasError() {
		return
	}
	org, site := state.Organization.ValueString(), state.Site.ValueString()
	var now brandingEnvelope
	found, err := r.readPart(ctx, org, site, &now)
	if err != nil {
		addError(&resp.Diagnostics, "Could not read the branding", err)
		return
	}
	v := now.Branding
	if !found || (v.Name == nil && v.Accent == nil && v.Logo == nil) {
		removeGone(ctx, resp, map[string]string{"organization": org, "site": site})
		return
	}
	state.fromView(v)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
	resp.Diagnostics.Append(keepVersion(ctx, resp.Private, v.UpdatedAt)...)
	resp.Diagnostics.Append(r.setKeys(ctx, &resp.State, resp.Identity, org, site)...)
}

func (r *siteBrandingResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	org, site, d := r.keys(ctx, req.State)
	if resp.Diagnostics.Append(d...); !resp.Diagnostics.HasError() {
		r.resetPart(ctx, &resp.Diagnostics, org, site, map[string]any{"name": nil, "accent": nil, "logo": nil})
	}
}

// ---------------------------------------------------------------------------------------------------------------------
// authproxy_site_sign_in_page

type siteSignInPageResource struct{ siteSettingBase }

func newSiteSignInPageResource() resource.Resource {
	return &siteSignInPageResource{siteSettingBase{typeName: "site_sign_in_page", segment: "sign-in-page", what: "sign-in page"}}
}

var (
	_ resource.ResourceWithConfigure   = (*siteSignInPageResource)(nil)
	_ resource.ResourceWithImportState = (*siteSignInPageResource)(nil)
	_ resource.ResourceWithIdentity    = (*siteSignInPageResource)(nil)
	_ resource.ResourceWithModifyPlan  = (*siteSignInPageResource)(nil)
)

type siteSignInPageModel struct {
	ID           types.String `tfsdk:"id"`
	Organization types.String `tfsdk:"organization"`
	Site         types.String `tfsdk:"site"`
	Path         types.String `tfsdk:"path"`
	Assets       types.Set    `tfsdk:"assets"`
}

type signInPageEnvelope struct {
	SignInPage *struct {
		Path   string   `json:"path"`
		Assets []string `json:"assets"`
	} `json:"signInPage"`
	ClosedFiles *float64 `json:"closedFiles"`
}

// sitePathValue: an absolute path as AuthProxy stores it, without a / at its end.
func sitePathValue() stringRule {
	return stringRule{desc: "a path such as /login", check: func(v string) string {
		if len(v) < 2 || len(v) > 600 || v[0] != '/' || strings.HasSuffix(v, "/") || jsTrim(v) != v {
			return "must be a path such as /login, without a / at its end"
		}
		return ""
	}}
}

func (r *siteSignInPageResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	attrs := r.keyAttributes()
	attrs["path"] = schema.StringAttribute{Required: true, Validators: []validator.String{sitePathValue()},
		MarkdownDescription: "The page's exact path on the site, such as `/login`."}
	attrs["assets"] = schema.SetAttribute{ElementType: types.StringType, Optional: true, Computed: true, Default: setdefault.StaticValue(emptyStringSet()),
		Validators:          []validator.Set{eachString{rule: sitePathValue(), max: 3}},
		MarkdownDescription: "Folders with the files the page loads, such as `/login-assets` (3 at most). Everybody can read all of them."}
	resp.Schema = schema.Schema{
		MarkdownDescription: "A page of your own app that asks people to sign in to a web site, in place of AuthProxy's (one per site; owners " +
			"and admins). AuthProxy requests the page when it is set: the app must already answer it with HTML and 200, without a " +
			"redirect, to somebody who isn't signed in.",
		Attributes: attrs,
	}
}

func (m *siteSignInPageModel) fromView(v signInPageEnvelope) {
	m.Path, m.Assets = types.StringValue(v.SignInPage.Path), stringSet(v.SignInPage.Assets)
}

func (r *siteSignInPageResource) apply(ctx context.Context, plan *siteSignInPageModel, diags *diag.Diagnostics) error {
	org, site := plan.Organization.ValueString(), plan.Site.ValueString()
	var out signInPageEnvelope
	if err := r.patchPart(ctx, org, site, map[string]any{"path": plan.Path.ValueString(), "assets": setStrings(plan.Assets)}, &out); err != nil {
		return err
	}
	if out.SignInPage == nil {
		return fmt.Errorf("AuthProxy answered without the page")
	}
	if n := out.ClosedFiles; n != nil && *n > 0 {
		diags.AddAttributeWarning(path.Root("assets"), "Files people can't read before they sign in",
			fmt.Sprintf("The page loads %d file(s) outside `assets`, which AuthProxy refuses to people who aren't signed in: put them in a folder listed there.", int(*n)))
	}
	plan.fromView(out)
	plan.ID = types.StringValue(org + "/" + site)
	return nil
}

func (r *siteSignInPageResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan siteSignInPageModel
	if resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...); resp.Diagnostics.HasError() {
		return
	}
	org, site := plan.Organization.ValueString(), plan.Site.ValueString()
	var now signInPageEnvelope
	found, err := r.readPart(ctx, org, site, &now)
	switch {
	case err == nil && !found:
		err = siteGone(site)
	case err == nil && now.SignInPage != nil:
		r.alreadyThere(&resp.Diagnostics, org+"/"+site)
		return
	case err == nil:
		err = r.apply(ctx, &plan, &resp.Diagnostics)
	}
	if err != nil {
		addError(&resp.Diagnostics, "Could not set the sign-in page", err)
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
	resp.Diagnostics.Append(r.setKeys(ctx, &resp.State, resp.Identity, org, site)...)
}

func (r *siteSignInPageResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state siteSignInPageModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	org, site := plan.Organization.ValueString(), plan.Site.ValueString()
	var now signInPageEnvelope
	found, err := r.readPart(ctx, org, site, &now)
	switch {
	case err == nil && !found:
		err = siteGone(site)
	case err == nil && now.SignInPage == nil:
		err = changedMeanwhile([]string{"it was removed"})
	case err == nil:
		held := state
		held.fromView(now)
		err = changedAttributes([]attributeValues{{"path", state.Path, held.Path, plan.Path}, {"assets", state.Assets, held.Assets, plan.Assets}})
	}
	if err == nil {
		err = r.apply(ctx, &plan, &resp.Diagnostics)
	}
	if err != nil {
		addError(&resp.Diagnostics, "Could not update the sign-in page", err)
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
	resp.Diagnostics.Append(r.setKeys(ctx, &resp.State, resp.Identity, org, site)...)
}

func (r *siteSignInPageResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state siteSignInPageModel
	if resp.Diagnostics.Append(req.State.Get(ctx, &state)...); resp.Diagnostics.HasError() {
		return
	}
	org, site := state.Organization.ValueString(), state.Site.ValueString()
	var now signInPageEnvelope
	found, err := r.readPart(ctx, org, site, &now)
	if err != nil {
		addError(&resp.Diagnostics, "Could not read the sign-in page", err)
		return
	}
	if !found || now.SignInPage == nil {
		removeGone(ctx, resp, map[string]string{"organization": org, "site": site})
		return
	}
	state.fromView(now)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
	resp.Diagnostics.Append(r.setKeys(ctx, &resp.State, resp.Identity, org, site)...)
}

func (r *siteSignInPageResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	org, site, d := r.keys(ctx, req.State)
	if resp.Diagnostics.Append(d...); !resp.Diagnostics.HasError() {
		r.resetPart(ctx, &resp.Diagnostics, org, site, map[string]any{"path": nil})
	}
}

// ---------------------------------------------------------------------------------------------------------------------
// authproxy_site_event_webhooks

type siteEventWebhooksResource struct{ siteSettingBase }

func newSiteEventWebhooksResource() resource.Resource {
	return &siteEventWebhooksResource{siteSettingBase{typeName: "site_event_webhooks", segment: "event-webhooks", what: "list of event webhook hosts"}}
}

var (
	_ resource.ResourceWithConfigure   = (*siteEventWebhooksResource)(nil)
	_ resource.ResourceWithImportState = (*siteEventWebhooksResource)(nil)
	_ resource.ResourceWithIdentity    = (*siteEventWebhooksResource)(nil)
	_ resource.ResourceWithModifyPlan  = (*siteEventWebhooksResource)(nil)
)

type siteEventWebhooksModel struct {
	ID           types.String `tfsdk:"id"`
	Organization types.String `tfsdk:"organization"`
	Site         types.String `tfsdk:"site"`
	Hosts        types.Set    `tfsdk:"hosts"`
}

type eventWebhookHosts struct {
	Hosts []string `json:"hosts"`
}

func (r *siteEventWebhooksResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	attrs := r.keyAttributes()
	attrs["hosts"] = schema.SetAttribute{ElementType: types.StringType, Required: true,
		Validators: []validator.Set{eachString{rule: matches(cimdHostRE, "a lowercase host name such as hooks.example.com (no https://, path or port)"), min: 1, max: 10}},
		MarkdownDescription: "The whole list of hosts that may receive the site's events by webhook, exactly as in the app's callback " +
			"address (1 to 10)."}
	resp.Schema = schema.Schema{
		MarkdownDescription: "The hosts that may receive an MCP site's events by webhook (one list per site). Signed-in people can then have the " +
			"events they may see sent there, outside AuthProxy. Events must also be on for the server (`events` of " +
			"`authproxy_site_mcp_server`). Taking a host off stops its deliveries at the next event.",
		Attributes: attrs,
	}
}

// save writes the list; state (nil on a create) is what the last refresh read.
func (r *siteEventWebhooksResource) save(ctx context.Context, plan *siteEventWebhooksModel, state *siteEventWebhooksModel, diags *diag.Diagnostics) bool {
	org, site := plan.Organization.ValueString(), plan.Site.ValueString()
	var now, out eventWebhookHosts
	found, err := r.readPart(ctx, org, site, &now)
	switch {
	case err == nil && !found:
		err = siteGone(site)
	case err == nil && state == nil && len(now.Hosts) > 0:
		r.alreadyThere(diags, org+"/"+site)
		return false
	case err == nil && state != nil:
		err = changedAttributes([]attributeValues{{"hosts", state.Hosts, attr.Value(stringSet(now.Hosts)), plan.Hosts}})
	}
	if err == nil {
		err = r.patchPart(ctx, org, site, map[string]any{"hosts": setStrings(plan.Hosts)}, &out)
	}
	if err != nil {
		addError(diags, "Could not set the event webhook hosts", err)
		return false
	}
	plan.Hosts, plan.ID = stringSet(out.Hosts), types.StringValue(org+"/"+site)
	return true
}

func (r *siteEventWebhooksResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan siteEventWebhooksModel
	if resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...); resp.Diagnostics.HasError() || !r.save(ctx, &plan, nil, &resp.Diagnostics) {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
	resp.Diagnostics.Append(r.setKeys(ctx, &resp.State, resp.Identity, plan.Organization.ValueString(), plan.Site.ValueString())...)
}

func (r *siteEventWebhooksResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state siteEventWebhooksModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() || !r.save(ctx, &plan, &state, &resp.Diagnostics) {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
	resp.Diagnostics.Append(r.setKeys(ctx, &resp.State, resp.Identity, plan.Organization.ValueString(), plan.Site.ValueString())...)
}

func (r *siteEventWebhooksResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state siteEventWebhooksModel
	if resp.Diagnostics.Append(req.State.Get(ctx, &state)...); resp.Diagnostics.HasError() {
		return
	}
	org, site := state.Organization.ValueString(), state.Site.ValueString()
	var now eventWebhookHosts
	found, err := r.readPart(ctx, org, site, &now)
	if err != nil {
		addError(&resp.Diagnostics, "Could not read the event webhook hosts", err)
		return
	}
	if !found || len(now.Hosts) == 0 {
		removeGone(ctx, resp, map[string]string{"organization": org, "site": site})
		return
	}
	state.Hosts = stringSet(now.Hosts)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
	resp.Diagnostics.Append(r.setKeys(ctx, &resp.State, resp.Identity, org, site)...)
}

func (r *siteEventWebhooksResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	org, site, d := r.keys(ctx, req.State)
	if resp.Diagnostics.Append(d...); !resp.Diagnostics.HasError() {
		r.resetPart(ctx, &resp.Diagnostics, org, site, map[string]any{"hosts": []string{}})
	}
}
