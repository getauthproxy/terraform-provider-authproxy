package provider

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64default"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/objectplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/setdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"

	"github.com/getauthproxy/terraform-provider-authproxy/internal/client"
)

// authproxy_site: sites_create, sites_get, sites_delete and the sites_update_* / sites_set_enabled writes (x-resources
// `site`, key `slug`; ADR-067 §6). Every write is diff-driven against what AuthProxy holds (a fresh sites_get on
// update, the create's answer on create), in a fixed order: the type first (it turns MCP Apps / ID-JAG off when it
// leaves mcp / web), then the backend or the tunnel, session, client registration, identity assertion, the three
// switches, and `enabled` last. Not here: backend authentication and Code Mode (they can depend on attachments, which
// depend on the site), path rules and tool rules (ADR-067 §16, later PRs); attachments are their own resources.

var backendURLRE = regexp.MustCompile(`^https?://[^\s]+$`)

const (
	defaultSessionDuration    = 86400
	defaultSessionMaxLifetime = 604800
	maxSessionSeconds         = 2592000
)

type siteResource struct{ data *providerData }

func newSiteResource() resource.Resource { return &siteResource{} }

var (
	_ resource.ResourceWithConfigure      = (*siteResource)(nil)
	_ resource.ResourceWithImportState    = (*siteResource)(nil)
	_ resource.ResourceWithIdentity       = (*siteResource)(nil)
	_ resource.ResourceWithModifyPlan     = (*siteResource)(nil)
	_ resource.ResourceWithValidateConfig = (*siteResource)(nil)
)

var (
	siteTunnelAttrTypes        = map[string]attr.Type{"local_url_hint": types.StringType}
	identityAssertionAttrTypes = map[string]attr.Type{
		"method": types.StringType, "header_name": types.StringType, "audience": types.StringType,
		"ttl_seconds": types.Int64Type, "algorithm": types.StringType,
	}
)

type siteModel struct {
	ID                       types.String `tfsdk:"id"`
	Organization             types.String `tfsdk:"organization"`
	Slug                     types.String `tfsdk:"slug"`
	Name                     types.String `tfsdk:"name"`
	SiteType                 types.String `tfsdk:"site_type"`
	Template                 types.String `tfsdk:"template"`
	TemplateOption           types.String `tfsdk:"template_option"`
	BackendURL               types.String `tfsdk:"backend_url"`
	Tunnel                   types.Object `tfsdk:"tunnel"`
	InitialIdentityProviders types.Set    `tfsdk:"initial_identity_providers"`
	Enabled                  types.Bool   `tfsdk:"enabled"`
	SessionDuration          types.Int64  `tfsdk:"session_duration"`
	SessionRefresh           types.Bool   `tfsdk:"session_refresh"`
	SessionMaxLifetime       types.Int64  `tfsdk:"session_max_lifetime"`
	AttributeMaxAge          types.Int64  `tfsdk:"attribute_max_age"`
	CimdEnabled              types.Bool   `tfsdk:"cimd_enabled"`
	DcrEnabled               types.Bool   `tfsdk:"dcr_enabled"`
	CimdAllowedHosts         types.Set    `tfsdk:"cimd_allowed_hosts"`
	McpApps                  types.Bool   `tfsdk:"mcp_apps"`
	IDJag                    types.Bool   `tfsdk:"id_jag"`
	AccessRequests           types.Bool   `tfsdk:"access_requests"`
	IdentityAssertion        types.Object `tfsdk:"identity_assertion"`
	SiteID                   types.String `tfsdk:"site_id"`
	Subdomain                types.String `tfsdk:"subdomain"`
	URL                      types.String `tfsdk:"url"`
	CodeMode                 types.String `tfsdk:"code_mode"`
	BackendAuthMethod        types.String `tfsdk:"backend_auth_method"`
}

// siteView: the fields of sites_get this resource reads.
type siteView struct {
	ID                      string         `json:"id"`
	Name                    string         `json:"name"`
	Slug                    string         `json:"slug"`
	Subdomain               string         `json:"subdomain"`
	URL                     *string        `json:"url"`
	BackendURL              *string        `json:"backendUrl"`
	SessionDuration         *float64       `json:"sessionDuration"`
	SessionRefresh          bool           `json:"sessionRefresh"`
	SessionMaxLifetime      *float64       `json:"sessionMaxLifetime"`
	AttributeMaxAge         *float64       `json:"attributeMaxAge"`
	Enabled                 bool           `json:"enabled"`
	SiteType                string         `json:"siteType"`
	CimdEnabled             bool           `json:"cimdEnabled"`
	CimdAllowedHosts        []string       `json:"cimdAllowedHosts"`
	DcrEnabled              bool           `json:"dcrEnabled"`
	CodeMode                string         `json:"codeMode"`
	McpApps                 bool           `json:"mcpApps"`
	IDJag                   bool           `json:"idJag"`
	AccessRequests          bool           `json:"accessRequests"`
	BackendAuthMethod       string         `json:"backendAuthMethod"`
	IdentityAssertionMethod string         `json:"identityAssertionMethod"`
	IdentityAssertionConfig map[string]any `json:"identityAssertionConfig"`
	Template                *string        `json:"template"`
	Tunnel                  *struct {
		Active       bool    `json:"active"`
		LocalURLHint *string `json:"localUrlHint"`
	} `json:"tunnel"`
}

type siteEnvelopeFull struct {
	Site siteView `json:"site"`
}

func (r *siteResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_site"
}

func (r *siteResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	replace := []planmodifier.String{stringplanmodifier.RequiresReplace(), stringplanmodifier.UseStateForUnknown()}
	keep := []planmodifier.String{stringplanmodifier.UseStateForUnknown()}
	duration := func(desc string, def int64) schema.Int64Attribute {
		return schema.Int64Attribute{Optional: true, Computed: true, Default: int64default.StaticInt64(def),
			Validators: []validator.Int64{int64Range{1, maxSessionSeconds}}, MarkdownDescription: desc}
	}
	flag := func(desc string, def bool) schema.BoolAttribute {
		return schema.BoolAttribute{Optional: true, Computed: true, Default: booldefault.StaticBool(def), MarkdownDescription: desc}
	}
	resp.Schema = schema.Schema{
		MarkdownDescription: "A site: a `<slug>.on.authproxy.app` address in front of a backend (or an app served through " +
			"AuthProxy Tunnel, or a template that needs no backend). Identity providers, access policies, service accounts, MCP " +
			"servers, registered clients and rate limits are attached with the `authproxy_site_*` resources. A new site starts " +
			"with the built-in identity providers in `initial_identity_providers` and its own `<slug>-access` access policy " +
			"(allowing the person who created it); this resource doesn't manage that policy.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{Computed: true, PlanModifiers: keep, MarkdownDescription: "`<organization>/<slug>`, also the import id."},
			"organization": schema.StringAttribute{Optional: true, Computed: true, PlanModifiers: replace,
				Validators:          []validator.String{slugValue()},
				MarkdownDescription: "The organization's slug; the provider's `organization` when not set. Changing it replaces the site."},
			"slug": schema.StringAttribute{Required: true, PlanModifiers: replace, Validators: []validator.String{slugValue()},
				MarkdownDescription: "The site's slug, also its subdomain. Changing it replaces the site (a new address; everyone " +
					"signed in is signed out)."},
			"name": schema.StringAttribute{Required: true, Validators: []validator.String{trimmedText(1, 100)},
				MarkdownDescription: "Display name. AuthProxy has no rename operation: a change is a plan error (rename it in the " +
					"dashboard, then here)."},
			"site_type": schema.StringAttribute{Optional: true, Computed: true, Validators: []validator.String{oneOf("web", "mcp", "api")},
				MarkdownDescription: "`web` (people sign in in a browser), `mcp` (an MCP server: OAuth for MCP clients) or `api` " +
					"(bearer tokens). Not set: `web`, or the template's type."},
			"template": schema.StringAttribute{Optional: true, PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
				Validators: []validator.String{oneOf("sample_app", "public_mcp", "openapi_petstore")},
				MarkdownDescription: "A site that works with no backend of yours (`sample_app`, `public_mcp`, `openapi_petstore`); " +
					"it decides the type and the backend. Changing it replaces the site."},
			"template_option": schema.StringAttribute{Optional: true, PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
				Validators: []validator.String{trimmedText(1, 40)}, MarkdownDescription: "The template's option, if it has one."},
			"backend_url": schema.StringAttribute{Optional: true, Computed: true,
				Validators: []validator.String{matches(backendURLRE, "an http:// or https:// URL reachable from the internet")},
				MarkdownDescription: "The backend AuthProxy forwards to, reachable from the internet (a local or private address is " +
					"refused: use `tunnel`). Required unless `template` or `tunnel` is set."},
			"tunnel": schema.SingleNestedAttribute{Optional: true,
				Attributes: map[string]schema.Attribute{
					"local_url_hint": schema.StringAttribute{Optional: true, Validators: []validator.String{trimmedText(1, 2048)},
						MarkdownDescription: "Where the app runs on your machine, e.g. `http://localhost:3000` (display only)."},
				},
				MarkdownDescription: "Serve the site from an app on your machine or private network through AuthProxy Tunnel (no " +
					"public URL); run the connector the dashboard shows. Removing it needs `backend_url`."},
			"initial_identity_providers": schema.SetAttribute{ElementType: types.StringType, Optional: true, Computed: true,
				Default:    setdefault.StaticValue(types.SetValueMust(types.StringType, []attr.Value{types.StringValue("google"), types.StringValue("github")})),
				Validators: []validator.Set{eachString{rule: oneOf("google", "github", "microsoft"), min: 1, max: 3, unique: true}},
				MarkdownDescription: "The built-in identity providers attached when the site is created (default `google`, `github`). " +
					"Used at create only; manage them afterwards with `authproxy_site_identity_provider` (which adopts these)."},
			"enabled":          flag("Whether the site serves requests (default true).", true),
			"session_duration": duration("Session length in seconds (default 86400, at most 2592000).", defaultSessionDuration),
			"session_refresh":  flag("Whether activity extends the session, up to `session_max_lifetime` (default true).", true),
			"session_max_lifetime": duration("Longest a session lasts in seconds, refreshes included (default 604800, at most "+
				"2592000; at least `session_duration`).", defaultSessionMaxLifetime),
			"attribute_max_age": schema.Int64Attribute{Optional: true, Validators: []validator.Int64{int64Range{900, 604800}},
				MarkdownDescription: "How long identity-provider attributes (groups, claims) are trusted before a new sign-in, in " +
					"seconds (900-604800); not set: for the whole session."},
			"cimd_enabled": flag("MCP / API sites: clients may register with a Client ID Metadata Document URL (default true).", true),
			"dcr_enabled":  flag("MCP / API sites: Dynamic Client Registration (default true).", true),
			"cimd_allowed_hosts": schema.SetAttribute{ElementType: types.StringType, Optional: true,
				Validators:          []validator.Set{eachString{rule: lowerTrimmed(253), min: 1, max: 20, unique: true}},
				MarkdownDescription: "Hosts a Client ID Metadata Document may come from (1-20); not set: any host."},
			"mcp_apps": flag("MCP sites: MCP Apps (interactive views of the attached servers; default false; owners and admins).", false),
			"id_jag":   flag("MCP / API sites: Enterprise-Managed Authorization (ID-JAG; default false; owners and admins).", false),
			"access_requests": flag("People refused by the access policies may ask for access from the 403 page (default false; "+
				"owners and admins).", false),
			"identity_assertion": schema.SingleNestedAttribute{Optional: true, Computed: true,
				PlanModifiers: []planmodifier.Object{objectplanmodifier.UseStateForUnknown()},
				Attributes: map[string]schema.Attribute{
					"method": schema.StringAttribute{Required: true, Validators: []validator.String{oneOf("none", "signed_jwt")},
						MarkdownDescription: "`signed_jwt` (a signed JWT per request, checked against the site's JWKS) or `none`."},
					"header_name": schema.StringAttribute{Optional: true, Validators: []validator.String{matches(headerNameRE, "an HTTP header name")},
						MarkdownDescription: "The header carrying the JWT; AuthProxy's default when not set."},
					"audience": schema.StringAttribute{Optional: true, Validators: []validator.String{trimmedText(1, 512)},
						MarkdownDescription: "The JWT's `aud`; the site's URL when not set."},
					"ttl_seconds": schema.Int64Attribute{Optional: true, Validators: []validator.Int64{int64Range{30, 3600}},
						MarkdownDescription: "The JWT's lifetime (30-3600 s)."},
					"algorithm": schema.StringAttribute{Optional: true, Validators: []validator.String{oneOf("ES256", "RS256")},
						MarkdownDescription: "`ES256` or `RS256`; a change re-keys the site."},
				},
				MarkdownDescription: "The identity assertion to the backend. Not set: left to AuthProxy (`none`, or the template's)."},
			"site_id":   schema.StringAttribute{Computed: true, PlanModifiers: keep, MarkdownDescription: "AuthProxy's internal id."},
			"subdomain": schema.StringAttribute{Computed: true, PlanModifiers: keep, MarkdownDescription: "The site's subdomain."},
			"url":       schema.StringAttribute{Computed: true, PlanModifiers: keep, MarkdownDescription: "The site's address."},
			"code_mode": schema.StringAttribute{Computed: true, MarkdownDescription: "The Code Mode policy (read only here)."},
			"backend_auth_method": schema.StringAttribute{Computed: true, PlanModifiers: keep,
				MarkdownDescription: "How AuthProxy authenticates to the backend (read only here)."},
		},
	}
}

var headerNameRE = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,128}$")

func (r *siteResource) IdentitySchema(_ context.Context, _ resource.IdentitySchemaRequest, resp *resource.IdentitySchemaResponse) {
	resp.IdentitySchema = entityIdentitySchema()
}

func (r *siteResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if data := configureData(req, resp); data != nil {
		r.data = data
	}
}

// ValidateConfig: one of backend_url, template, tunnel; no site_type with a template; duration ≤ max lifetime.
func (r *siteResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var c siteModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &c)...)
	if resp.Diagnostics.HasError() {
		return
	}
	set := func(v attr.Value) bool { return !v.IsNull() }
	n := 0
	for _, v := range []attr.Value{c.BackendURL, c.Template, c.Tunnel} {
		if set(v) {
			n++
		}
	}
	if n > 1 {
		resp.Diagnostics.AddAttributeError(path.Root("backend_url"), "Conflicting backends",
			"Set one of backend_url, template and tunnel.")
	}
	if n == 0 {
		resp.Diagnostics.AddAttributeError(path.Root("backend_url"), "No backend",
			"Set backend_url (your backend), template (a site that needs no backend) or tunnel (an app on your machine).")
	}
	if set(c.Template) && set(c.SiteType) {
		resp.Diagnostics.AddAttributeError(path.Root("site_type"), "Type decided by the template",
			"A template decides the site's type: leave site_type out.")
	}
	if set(c.TemplateOption) && !set(c.Template) {
		resp.Diagnostics.AddAttributeError(path.Root("template_option"), "No template", "template_option needs template.")
	}
	// The type rules AuthProxy applies, checked here so a create never stops half-way (a failed create is tainted, and a
	// replacement deletes the site). A template's type is known at apply only: AuthProxy checks those.
	if t := c.SiteType; !set(c.Template) && !t.IsUnknown() {
		siteType := "web"
		if !t.IsNull() {
			siteType = t.ValueString()
		}
		if known(c.McpApps) && c.McpApps.ValueBool() && siteType != "mcp" {
			resp.Diagnostics.AddAttributeError(path.Root("mcp_apps"), "MCP Apps need an mcp site", "Set site_type = \"mcp\" or turn mcp_apps off.")
		}
		if known(c.IDJag) && c.IDJag.ValueBool() && siteType == "web" {
			resp.Diagnostics.AddAttributeError(path.Root("id_jag"), "ID-JAG needs an mcp or api site", "Set site_type to \"mcp\" or \"api\", or turn id_jag off.")
		}
	}
	d, m := c.SessionDuration, c.SessionMaxLifetime
	dv, mv := int64(defaultSessionDuration), int64(defaultSessionMaxLifetime)
	if !d.IsNull() {
		dv = d.ValueInt64()
	}
	if !m.IsNull() {
		mv = m.ValueInt64()
	}
	if !d.IsUnknown() && !m.IsUnknown() && dv > mv {
		resp.Diagnostics.AddAttributeError(path.Root("session_duration"), "Session longer than its maximum",
			fmt.Sprintf("session_duration (%d) must not exceed session_max_lifetime (%d).", dv, mv))
	}
}

func (r *siteResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	planOrganization(ctx, r.data, req, resp, "site_id", "subdomain", "url", "backend_auth_method", "code_mode")
	if req.Plan.Raw.IsNull() || resp.Diagnostics.HasError() {
		return
	}
	var cfg, plan siteModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	resp.Diagnostics.Append(resp.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	var state *siteModel
	if !req.State.Raw.IsNull() {
		state = &siteModel{}
		resp.Diagnostics.Append(req.State.Get(ctx, state)...)
		if resp.Diagnostics.HasError() {
			return
		}
	}
	// A rename has no operation, and a replacement would delete the site.
	if state != nil && !plan.Name.IsUnknown() && plan.Name.ValueString() != state.Name.ValueString() &&
		plan.Slug.ValueString() == state.Slug.ValueString() {
		resp.Diagnostics.AddAttributeError(path.Root("name"), "A site can't be renamed here",
			fmt.Sprintf("AuthProxy has no rename operation, and replacing the site would delete it. Rename %q in the dashboard "+
				"to %q, then apply again.", state.Name.ValueString(), plan.Name.ValueString()))
		return
	}
	replaced := state == nil || len(resp.RequiresReplace) > 0
	// site_type not configured: web, or the template's (known from state, unknown on create).
	if cfg.SiteType.IsNull() {
		switch {
		case !cfg.Template.IsNull() && !replaced:
			plan.SiteType = state.SiteType
		case !cfg.Template.IsNull():
			plan.SiteType = types.StringUnknown()
		default:
			plan.SiteType = types.StringValue("web")
		}
	}
	// backend_url not configured: the template's, or the tunnel's; unknown when that changes.
	if cfg.BackendURL.IsNull() {
		if replaced || state.Tunnel.IsNull() != cfg.Tunnel.IsNull() {
			plan.BackendURL = types.StringUnknown()
		} else {
			plan.BackendURL = state.BackendURL
		}
	}
	// Code Mode is turned off by AuthProxy when the site leaves mcp.
	if replaced || plan.SiteType.IsUnknown() || plan.SiteType.ValueString() != state.SiteType.ValueString() {
		plan.CodeMode = types.StringUnknown()
	} else {
		plan.CodeMode = state.CodeMode
	}
	// Used at create only: never a diff afterwards.
	if !replaced {
		plan.InitialIdentityProviders = state.InitialIdentityProviders
		if plan.InitialIdentityProviders.IsNull() {
			plan.InitialIdentityProviders = cfgOrDefaultProviders(cfg.InitialIdentityProviders)
		}
	}
	resp.Diagnostics.Append(resp.Plan.Set(ctx, &plan)...)
}

func cfgOrDefaultProviders(v types.Set) types.Set {
	if !v.IsNull() && !v.IsUnknown() {
		return v
	}
	return stringSet([]string{"google", "github"})
}

func (r *siteResource) path(org string, rest ...string) string {
	return client.Path(append([]string{"api", org, "sites"}, rest...)...)
}

func (r *siteResource) get(ctx context.Context, org, slug string) (siteView, error) {
	var out siteEnvelopeFull
	err := r.data.client.Do(ctx, http.MethodGet, r.path(org, slug), nil, nil, &out)
	return out.Site, err
}

// fromView maps what AuthProxy holds into the model (initial_identity_providers stays as it was: create only).
func (m *siteModel) fromView(org string, v siteView) {
	str := func(p *string) types.String {
		if p == nil {
			return types.StringNull()
		}
		return types.StringValue(*p)
	}
	num := func(p *float64, def int64) types.Int64 {
		if p == nil {
			return types.Int64Value(def)
		}
		return types.Int64Value(int64(*p))
	}
	m.Organization = types.StringValue(org)
	m.Slug = types.StringValue(v.Slug)
	m.ID = types.StringValue(org + "/" + v.Slug)
	m.Name = types.StringValue(v.Name)
	m.SiteType = types.StringValue(v.SiteType)
	m.Template = str(v.Template)
	m.BackendURL = str(v.BackendURL)
	m.Tunnel = types.ObjectNull(siteTunnelAttrTypes)
	if v.Tunnel != nil && v.Tunnel.Active {
		m.Tunnel = types.ObjectValueMust(siteTunnelAttrTypes, map[string]attr.Value{"local_url_hint": str(v.Tunnel.LocalURLHint)})
	}
	m.Enabled = types.BoolValue(v.Enabled)
	m.SessionDuration = num(v.SessionDuration, defaultSessionDuration)
	m.SessionRefresh = types.BoolValue(v.SessionRefresh)
	m.SessionMaxLifetime = num(v.SessionMaxLifetime, defaultSessionMaxLifetime)
	m.AttributeMaxAge = types.Int64Null()
	if v.AttributeMaxAge != nil {
		m.AttributeMaxAge = types.Int64Value(int64(*v.AttributeMaxAge))
	}
	m.CimdEnabled = types.BoolValue(v.CimdEnabled)
	m.DcrEnabled = types.BoolValue(v.DcrEnabled)
	m.CimdAllowedHosts = types.SetNull(types.StringType)
	if v.CimdAllowedHosts != nil {
		m.CimdAllowedHosts = stringSet(v.CimdAllowedHosts)
	}
	m.McpApps = types.BoolValue(v.McpApps)
	m.IDJag = types.BoolValue(v.IDJag)
	m.AccessRequests = types.BoolValue(v.AccessRequests)
	m.IdentityAssertion = assertionFromView(v)
	m.SiteID = types.StringValue(v.ID)
	m.Subdomain = types.StringValue(v.Subdomain)
	m.URL = str(v.URL)
	m.CodeMode = types.StringValue(v.CodeMode)
	m.BackendAuthMethod = types.StringValue(v.BackendAuthMethod)
}

func assertionFromView(v siteView) types.Object {
	method := v.IdentityAssertionMethod
	if method == "" {
		method = "none"
	}
	s := func(k string) types.String {
		if x, ok := v.IdentityAssertionConfig[k].(string); ok && method == "signed_jwt" {
			return types.StringValue(x)
		}
		return types.StringNull()
	}
	ttl := types.Int64Null()
	if x, ok := v.IdentityAssertionConfig["ttlSeconds"].(float64); ok && method == "signed_jwt" {
		ttl = types.Int64Value(int64(x))
	}
	return types.ObjectValueMust(identityAssertionAttrTypes, map[string]attr.Value{
		"method": types.StringValue(method), "header_name": s("headerName"), "audience": s("audience"),
		"ttl_seconds": ttl, "algorithm": s("algorithm"),
	})
}

func objString(o types.Object, k string) types.String {
	if o.IsNull() || o.IsUnknown() {
		return types.StringNull()
	}
	v, _ := o.Attributes()[k].(basetypes.StringValue)
	return v
}

func objInt64(o types.Object, k string) types.Int64 {
	if o.IsNull() || o.IsUnknown() {
		return types.Int64Null()
	}
	v, _ := o.Attributes()[k].(basetypes.Int64Value)
	return v
}

func nullable(v types.String) any {
	if v.IsNull() || v.IsUnknown() {
		return nil
	}
	return v.ValueString()
}

func known(v attr.Value) bool { return !v.IsNull() && !v.IsUnknown() }

// write: one site operation.
type siteWrite struct {
	method, segment string
	body            map[string]any
}

// writes: the operations that bring `cur` to `plan`, in order. Optional+Computed values left unknown or unset in the
// plan are left alone.
func (r *siteResource) writes(plan, cur siteModel) []siteWrite {
	var out []siteWrite
	add := func(method, segment string, body map[string]any) {
		out = append(out, siteWrite{method, segment, body})
	}
	if known(plan.SiteType) && plan.SiteType.ValueString() != cur.SiteType.ValueString() {
		add(http.MethodPatch, "type", map[string]any{"siteType": plan.SiteType.ValueString()})
	}
	switch {
	case !plan.Tunnel.IsNull() && cur.Tunnel.IsNull():
		add(http.MethodPatch, "tunnel", map[string]any{"enable": true, "localUrlHint": nullable(objString(plan.Tunnel, "local_url_hint"))})
	case !plan.Tunnel.IsNull() && !objString(plan.Tunnel, "local_url_hint").Equal(objString(cur.Tunnel, "local_url_hint")):
		add(http.MethodPatch, "tunnel", map[string]any{"localUrlHint": nullable(objString(plan.Tunnel, "local_url_hint"))})
	case plan.Tunnel.IsNull() && known(plan.BackendURL) && (!cur.Tunnel.IsNull() || plan.BackendURL.ValueString() != cur.BackendURL.ValueString()):
		add(http.MethodPatch, "backend", map[string]any{"backendUrl": plan.BackendURL.ValueString()})
	}
	if !plan.SessionDuration.Equal(cur.SessionDuration) || !plan.SessionRefresh.Equal(cur.SessionRefresh) ||
		!plan.SessionMaxLifetime.Equal(cur.SessionMaxLifetime) || !plan.AttributeMaxAge.Equal(cur.AttributeMaxAge) {
		var maxAge any
		if known(plan.AttributeMaxAge) {
			maxAge = plan.AttributeMaxAge.ValueInt64()
		}
		add(http.MethodPatch, "session", map[string]any{"sessionDuration": plan.SessionDuration.ValueInt64(),
			"sessionRefresh": plan.SessionRefresh.ValueBool(), "sessionMaxLifetime": plan.SessionMaxLifetime.ValueInt64(),
			"attributeMaxAge": maxAge})
	}
	if !plan.CimdEnabled.Equal(cur.CimdEnabled) || !plan.DcrEnabled.Equal(cur.DcrEnabled) || !plan.CimdAllowedHosts.Equal(cur.CimdAllowedHosts) {
		var hosts any
		if known(plan.CimdAllowedHosts) {
			hosts = setStrings(plan.CimdAllowedHosts)
		}
		add(http.MethodPatch, "client-registration", map[string]any{"cimdEnabled": plan.CimdEnabled.ValueBool(),
			"dcrEnabled": plan.DcrEnabled.ValueBool(), "cimdAllowedHosts": hosts})
	}
	if known(plan.IdentityAssertion) && !plan.IdentityAssertion.Equal(cur.IdentityAssertion) {
		b := map[string]any{"method": objString(plan.IdentityAssertion, "method").ValueString()}
		if b["method"] == "signed_jwt" {
			cfg := map[string]any{}
			for attrName, field := range map[string]string{"header_name": "headerName", "audience": "audience", "algorithm": "algorithm"} {
				if v := objString(plan.IdentityAssertion, attrName); known(v) {
					cfg[field] = v.ValueString()
				}
			}
			if v := objInt64(plan.IdentityAssertion, "ttl_seconds"); known(v) {
				cfg["ttlSeconds"] = v.ValueInt64()
			}
			b["config"] = cfg
		}
		add(http.MethodPatch, "identity-assertion", b)
	}
	for _, s := range []struct {
		plan, cur types.Bool
		segment   string
		field     string
	}{
		{plan.AccessRequests, cur.AccessRequests, "access-requests", "enabled"},
		{plan.IDJag, cur.IDJag, "id-jag", "enabled"},
		{plan.McpApps, cur.McpApps, "mcp-apps", "mcpApps"},
	} {
		if known(s.plan) && !s.plan.Equal(s.cur) {
			add(http.MethodPatch, s.segment, map[string]any{s.field: s.plan.ValueBool()})
		}
	}
	if known(plan.Enabled) && !plan.Enabled.Equal(cur.Enabled) {
		add(http.MethodPost, "enabled", map[string]any{"enabled": plan.Enabled.ValueBool()})
	}
	return out
}

// apply runs the writes against the site and stores what AuthProxy then holds.
func (r *siteResource) apply(ctx context.Context, org string, plan *siteModel, cur siteView, what string) (siteView, error) {
	var current siteModel
	current.fromView(org, cur)
	ws := r.writes(*plan, current)
	if len(ws) > 0 && ws[0].segment == "type" {
		// The type first, then the rest against what it left (leaving mcp / web turns MCP Apps / ID-JAG off).
		if err := r.data.client.Do(ctx, ws[0].method, r.path(org, cur.Slug, "type"), nil, ws[0].body, nil); err != nil {
			return cur, fmt.Errorf("%s (type): %w", what, err)
		}
		next, err := r.get(ctx, org, cur.Slug)
		if err != nil {
			return cur, err
		}
		current.fromView(org, next)
		ws = r.writes(*plan, current)
	}
	for _, w := range ws {
		if err := r.data.client.Do(ctx, w.method, r.path(org, cur.Slug, w.segment), nil, w.body, nil); err != nil {
			return cur, fmt.Errorf("%s (%s): %w", what, w.segment, err)
		}
	}
	return r.get(ctx, org, cur.Slug)
}

func (r *siteResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan siteModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	org := plan.Organization.ValueString()
	body := map[string]any{"name": plan.Name.ValueString(), "slug": plan.Slug.ValueString(),
		"allowedProviders": setStrings(cfgOrDefaultProviders(plan.InitialIdentityProviders))}
	switch {
	case known(plan.Template):
		body["template"] = plan.Template.ValueString()
		if known(plan.TemplateOption) {
			body["templateOption"] = plan.TemplateOption.ValueString()
		}
	case !plan.Tunnel.IsNull():
		t := map[string]any{}
		if h := objString(plan.Tunnel, "local_url_hint"); known(h) {
			t["localUrlHint"] = h.ValueString()
		}
		body["tunnel"] = t
		body["siteType"] = plan.SiteType.ValueString()
	default:
		body["backendUrl"] = plan.BackendURL.ValueString()
		body["siteType"] = plan.SiteType.ValueString()
	}
	var out siteEnvelopeFull
	if err := r.data.client.Do(ctx, http.MethodPost, r.path(org), nil, body, &out); err != nil {
		addError(&resp.Diagnostics, "Could not create the site", err)
		return
	}
	// The site exists from here: keep it in state even when a later write fails, so the next apply finishes the job.
	view, err := r.apply(ctx, org, &plan, out.Site, "Could not configure the new site")
	providers := plan.InitialIdentityProviders
	plan.fromView(org, view)
	plan.InitialIdentityProviders = cfgOrDefaultProviders(providers)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
	resp.Diagnostics.Append(resp.Identity.Set(ctx, entityIdentity(org, view.Slug))...)
	if err != nil {
		addError(&resp.Diagnostics, "Could not configure the new site", err)
	}
}

func (r *siteResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state siteModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	org, slug := state.Organization.ValueString(), state.Slug.ValueString()
	view, err := r.get(ctx, org, slug)
	if client.IsNotFound(err) {
		if orgErr := goneOrError(ctx, r.data.client, org, orgProbe, err); orgErr != nil {
			addError(&resp.Diagnostics, "Could not read the site", orgErr)
			return
		}
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		addError(&resp.Diagnostics, "Could not read the site", err)
		return
	}
	providers := state.InitialIdentityProviders
	state.fromView(org, view)
	state.InitialIdentityProviders = providers
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
	resp.Diagnostics.Append(resp.Identity.Set(ctx, entityIdentity(org, slug))...)
}

func (r *siteResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan siteModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	org, slug := plan.Organization.ValueString(), plan.Slug.ValueString()
	cur, err := r.get(ctx, org, slug)
	if err != nil {
		addError(&resp.Diagnostics, "Could not update the site", err)
		return
	}
	view, err := r.apply(ctx, org, &plan, cur, "Could not update the site")
	providers := plan.InitialIdentityProviders
	plan.fromView(org, view)
	plan.InitialIdentityProviders = providers
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
	resp.Diagnostics.Append(resp.Identity.Set(ctx, entityIdentity(org, slug))...)
	if err != nil {
		addError(&resp.Diagnostics, "Could not update the site", err)
	}
}

func (r *siteResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state siteModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	org, slug := state.Organization.ValueString(), state.Slug.ValueString()
	// The confirmation is the site's name as AuthProxy holds it (a rename in the dashboard since the last refresh).
	name := state.Name.ValueString()
	if v, err := r.get(ctx, org, slug); err == nil {
		name = v.Name
	}
	err := r.data.client.Do(ctx, http.MethodDelete, r.path(org, slug), url.Values{"confirm": {name}}, nil, nil)
	if client.IsNotFound(err) {
		err = goneOrError(ctx, r.data.client, org, orgProbe, err)
	}
	if err != nil {
		addError(&resp.Diagnostics, "Could not delete the site", err)
	}
}

func (r *siteResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	importEntity(ctx, req, resp)
	if !resp.Diagnostics.HasError() {
		resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("initial_identity_providers"), types.SetNull(types.StringType))...)
	}
}
