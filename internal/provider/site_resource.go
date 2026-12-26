package provider

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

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
// update, the create's answer on create), in a fixed order: `enabled` first when it turns the site off, the type (it turns
// MCP Apps / ID-JAG off when it leaves mcp / web; to web, after the backend, which must then be an origin), the backend or
// the tunnel, session, client registration, identity assertion, the three switches, and `enabled` last when it turns the
// site on. A write refused right after the create deletes the new site (nothing is kept in state). Not here: backend authentication and Code Mode (they can depend on attachments, which
// depend on the site: authproxy_site_backend_auth and authproxy_site_code_mode, ADR-067 §16) and tool rules (on
// authproxy_site_mcp_server); attachments are their own resources.

var (
	backendURLRE = regexp.MustCompile(`^https?://[^\s]+$`)
	// cimdHostRE: the server's cimdAllowedHostSchema (an exact host name with at least one dot and one letter, or @verified).
	cimdHostRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)
	letterRE   = regexp.MustCompile(`[a-z]`)
)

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
	PathRules                types.List   `tfsdk:"path_rules"`
	PublicRequestsPerMinute  types.Int64  `tfsdk:"public_requests_per_minute"`
	App                      types.String `tfsdk:"app"`
	AppAddress               types.String `tfsdk:"app_address"`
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
	BackendAuthConfig       map[string]any `json:"backendAuthConfig"`
	IdentityAssertionMethod string         `json:"identityAssertionMethod"`
	IdentityAssertionConfig map[string]any `json:"identityAssertionConfig"`
	Template                *string        `json:"template"`
	App                     *string        `json:"app"`
	AppAddress              *string        `json:"appAddress"`
	PathRules               []pathRuleView `json:"pathRules"`
	PathRulesRevision       string         `json:"pathRulesRevision"`
	PublicRequestsPerMinute *float64       `json:"publicRequestsPerMinute"`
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
				MarkdownDescription: "Display name, fixed at creation (AuthProxy has no rename): a change is a plan error, unless " +
					"the slug or the organization changes too (which replaces the site)."},
			"site_type": schema.StringAttribute{Optional: true, Computed: true, Validators: []validator.String{oneOf("web", "mcp", "api")},
				MarkdownDescription: "`web` (people sign in in a browser), `mcp` (an MCP server: OAuth for MCP clients) or `api` " +
					"(bearer tokens). Not set: `web`, or the template's type."},
			"template": schema.StringAttribute{Optional: true, Computed: true,
				Validators: []validator.String{oneOf("sample_app", "public_mcp", "openapi_petstore")},
				MarkdownDescription: "Create the site from a template that works with no backend of yours (`sample_app`, " +
					"`public_mcp`, `openapi_petstore`); it decides the type and the backend. Used at create only: to move the site " +
					"to your own backend later, remove `template` and set `backend_url` (an in-place change). A later change of " +
					"`template` changes nothing (a warning says so); change the slug to start over from another template."},
			"template_option": schema.StringAttribute{Optional: true, Computed: true,
				Validators:          []validator.String{trimmedText(1, 40)},
				MarkdownDescription: "The template's option, if it has one (`sample_app`: `web` or `api`). Used at create only."},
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
					"seconds (900-604800); not set: AuthProxy's default, 8 hours."},
			"cimd_enabled": flag("MCP / API sites: clients may register with a Client ID Metadata Document URL (default true).", true),
			"dcr_enabled":  flag("MCP / API sites: Dynamic Client Registration (default true).", true),
			"cimd_allowed_hosts": schema.SetAttribute{ElementType: types.StringType, Optional: true,
				Validators: []validator.Set{eachString{rule: lowerTrimmed(253), min: 1, max: 20, unique: true}},
				MarkdownDescription: "Hosts a Client ID Metadata Document may come from (1-20): exact host names such as " +
					"`claude.ai`, or `@verified` (AuthProxy's verified clients); not set: any host."},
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
						MarkdownDescription: "The header carrying the JWT; AuthProxy's default when not set. This and the fields " +
							"below are for `signed_jwt` only."},
					"audience": schema.StringAttribute{Optional: true, Validators: []validator.String{trimmedText(1, 512)},
						MarkdownDescription: "The JWT's `aud`; the site's URL when not set."},
					"ttl_seconds": schema.Int64Attribute{Optional: true, Validators: []validator.Int64{int64Range{30, 3600}},
						MarkdownDescription: "The JWT's lifetime (30-3600 s)."},
					"algorithm": schema.StringAttribute{Optional: true, Validators: []validator.String{oneOf("ES256", "RS256")},
						MarkdownDescription: "`ES256` or `RS256`; a change re-keys the site."},
				},
				MarkdownDescription: "The identity assertion to the backend. Not set: left to AuthProxy (`none`, or the template's)."},
			"path_rules": pathRulesSchema(),
			"public_requests_per_minute": schema.Int64Attribute{Optional: true, Computed: true,
				Default: int64default.StaticInt64(defaultPublicRequestsPerMinute), Validators: []validator.Int64{int64Range{1, 10000}},
				MarkdownDescription: "Per-IP limit on public paths, requests per minute (1-10000, default 120)."},
			"app": schema.StringAttribute{Optional: true, Computed: true, Validators: []validator.String{matches(appKeyRE, "an app's key, such as grafana, or none")},
				MarkdownDescription: "The app behind the site, so that AuthProxy's checks and configuration lines fit it: `gitea`, " +
					"`grafana`, `metabase`, `n8n`, `open_webui`, `superset`, `uptime_kuma`, a key AuthProxy added since, or `none`. " +
					"It only records the app: give the site what the app's guide asks for with `identity_assertion` and " +
					"`app_address`. Web sites on your own backend. Not set: left as it is in AuthProxy."},
			"app_address": schema.StringAttribute{Optional: true, Computed: true, Validators: []validator.String{oneOf("backend", "site")},
				MarkdownDescription: "Which address the app thinks it has: `backend` (its own; right for most apps, and what a new site " +
					"gets) or `site` (this site's: for an app configured with that address). Not with `tunnel` (use the " +
					"connector's `--host-header`) or `template`. Not set: left as it is in AuthProxy."},
			"site_id":   schema.StringAttribute{Computed: true, PlanModifiers: keep, MarkdownDescription: "AuthProxy's internal id."},
			"subdomain": schema.StringAttribute{Computed: true, PlanModifiers: keep, MarkdownDescription: "The site's subdomain."},
			"url":       schema.StringAttribute{Computed: true, PlanModifiers: keep, MarkdownDescription: "The site's address."},
			"code_mode": schema.StringAttribute{Computed: true, MarkdownDescription: "The Code Mode policy (read only here)."},
			"backend_auth_method": schema.StringAttribute{Computed: true, PlanModifiers: keep,
				MarkdownDescription: "How AuthProxy authenticates to the backend (read only here)."},
		},
	}
}

var appKeyRE = regexp.MustCompile(`^[a-z][a-z0-9_]{0,39}$`)

// noApp: `app` when none is recorded (AuthProxy leaves the field out).
const noApp = "none"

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
	if set(c.Template) && set(c.BackendURL) {
		resp.Diagnostics.AddAttributeError(path.Root("template"), "A template site on your own backend",
			"template is used at create only: to move a template site to your own backend, remove template and keep backend_url.")
	}
	if set(c.Template) && set(c.SiteType) {
		resp.Diagnostics.AddAttributeError(path.Root("site_type"), "Type decided by the template",
			"A template decides the site's type: leave site_type out.")
	}
	for name, v := range map[string]types.String{"app": c.App, "app_address": c.AppAddress} {
		switch {
		case !known(v) || v.ValueString() == noApp:
		case set(c.Template):
			resp.Diagnostics.AddAttributeError(path.Root(name), "Not with a template", name+" is for a site on your own backend: a template brings its own.")
		case name == "app_address" && set(c.Tunnel):
			resp.Diagnostics.AddAttributeError(path.Root(name), "Not with a tunnel",
				"On a tunnel site the connector decides which address the app sees: use its --host-header option.")
		}
	}
	if set(c.TemplateOption) && !set(c.Template) {
		resp.Diagnostics.AddAttributeError(path.Root("template_option"), "No template", "template_option needs template.")
	}
	// The rules AuthProxy applies, checked here so a create rarely stops half-way (a refused write after the create
	// deletes the new site).
	siteType, typeKnown := configuredSiteType(c)
	validatePathRules(c.PathRules, siteType, typeKnown, c.BackendURL, &resp.Diagnostics)
	if typeKnown {
		if known(c.BackendURL) && siteType == "web" && hasPath(c.BackendURL.ValueString()) {
			resp.Diagnostics.AddAttributeError(path.Root("backend_url"), "A web site's backend is an origin",
				"A web site's backend_url must be an origin, with no path (a path is for mcp and api sites).")
		}
		if known(c.McpApps) && c.McpApps.ValueBool() && siteType != "mcp" {
			resp.Diagnostics.AddAttributeError(path.Root("mcp_apps"), "MCP Apps need an mcp site", "Set site_type = \"mcp\" or turn mcp_apps off.")
		}
		if known(c.IDJag) && c.IDJag.ValueBool() && siteType == "web" {
			resp.Diagnostics.AddAttributeError(path.Root("id_jag"), "ID-JAG needs an mcp or api site", "Set site_type to \"mcp\" or \"api\", or turn id_jag off.")
		}
	}
	if known(c.IdentityAssertion) && objString(c.IdentityAssertion, "method").ValueString() == "none" {
		for _, k := range []string{"header_name", "audience", "ttl_seconds", "algorithm"} {
			if !c.IdentityAssertion.Attributes()[k].IsNull() {
				resp.Diagnostics.AddAttributeError(path.Root("identity_assertion").AtName(k), "Settings of a signed JWT",
					k+" is for method = \"signed_jwt\": remove it, or set that method.")
			}
		}
	}
	if known(c.CimdAllowedHosts) {
		for _, h := range setStrings(c.CimdAllowedHosts) {
			if h != "@verified" && (!cimdHostRE.MatchString(h) || !letterRE.MatchString(h)) {
				resp.Diagnostics.AddAttributeError(path.Root("cimd_allowed_hosts"), "Not a host name",
					fmt.Sprintf("%q: use a host name such as claude.ai (no https://, path or port), or @verified.", h))
			}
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

// templateSiteType: the type a template creates (config/site-templates.ts templateSiteType).
func templateSiteType(template, option string) string {
	switch template {
	case "sample_app":
		if option == "api" {
			return "api"
		}
		return "web"
	default:
		return "mcp"
	}
}

// configuredSiteType: the type the configuration gives the site (site_type, the template's, or web); false when unknown.
func configuredSiteType(c siteModel) (string, bool) {
	switch {
	case c.Template.IsUnknown() || c.SiteType.IsUnknown() || c.TemplateOption.IsUnknown():
		return "", false
	case !c.Template.IsNull():
		return templateSiteType(c.Template.ValueString(), c.TemplateOption.ValueString()), true
	case !c.SiteType.IsNull():
		return c.SiteType.ValueString(), true
	}
	return "web", true
}

func hasPath(raw string) bool {
	p := urlPath(raw)
	return p != "" && p != "/"
}

func urlPath(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Path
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
	// Replaced: a new site, or a slug / organization change (attribute RequiresReplace isn't visible here).
	replaced := state == nil || len(resp.RequiresReplace) > 0 || !plan.Slug.Equal(state.Slug) ||
		(!plan.Organization.IsUnknown() && !plan.Organization.Equal(state.Organization))
	// A site has no rename (a slug or organization change replaces it, name included).
	if !replaced && !plan.Name.IsUnknown() && plan.Name.ValueString() != state.Name.ValueString() {
		resp.Diagnostics.AddAttributeError(path.Root("name"), "A site's name is fixed at creation",
			fmt.Sprintf("The name is fixed at creation: keep %q, or change the slug to replace the site (a new address; "+
				"everyone signed in is signed out).", state.Name.ValueString()))
		return
	}
	// Used at create only: kept from state when not configured; a configured change is recorded, with a warning.
	createOnly := func(name string, p *types.String, c types.String, s types.String) {
		switch {
		case replaced:
			if c.IsNull() {
				*p = types.StringNull()
			}
		case c.IsNull():
			*p = s
		case !s.IsNull() && !c.IsUnknown() && !c.Equal(s):
			resp.Diagnostics.AddAttributeWarning(path.Root(name), name+" is used at create only",
				name+" changes nothing on an existing site; the new value is only recorded. Change the slug to create the site again.")
		}
	}
	var stTemplate, stOption types.String
	if state != nil {
		stTemplate, stOption = state.Template, state.TemplateOption
	}
	createOnly("template", &plan.Template, cfg.Template, stTemplate)
	createOnly("template_option", &plan.TemplateOption, cfg.TemplateOption, stOption)
	// site_type not configured: web, or the template's (from state on an existing site).
	if cfg.SiteType.IsNull() {
		switch {
		case !cfg.Template.IsNull() && !replaced:
			plan.SiteType = state.SiteType
		case !cfg.Template.IsNull():
			if t, ok := configuredSiteType(cfg); ok {
				plan.SiteType = types.StringValue(t)
			} else {
				plan.SiteType = types.StringUnknown()
			}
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
	// Code Mode: read only here, and kept by AuthProxy across type changes.
	if replaced {
		plan.CodeMode = types.StringUnknown()
	} else {
		plan.CodeMode = state.CodeMode
	}
	// Left to AuthProxy when not configured: kept, so an unrelated change doesn't show them as unknown.
	if !replaced && cfg.App.IsNull() {
		plan.App = state.App
	}
	if !replaced && cfg.AppAddress.IsNull() {
		plan.AppAddress = state.AppAddress
	}
	// Used at create only: kept from state when not configured (null after an import); a configured change is recorded,
	// with a warning when it differs from what the site was created with.
	if !replaced {
		ip := cfg.InitialIdentityProviders
		switch {
		case ip.IsNull():
			plan.InitialIdentityProviders = state.InitialIdentityProviders
		case !state.InitialIdentityProviders.IsNull() && !ip.IsUnknown() && !ip.Equal(state.InitialIdentityProviders):
			resp.Diagnostics.AddAttributeWarning(path.Root("initial_identity_providers"), "initial_identity_providers is used at create only",
				"It changes nothing on an existing site; the new value is only recorded. Attach or detach identity providers "+
					"with authproxy_site_identity_provider.")
		}
	}
	// Restrict rules AuthProxy holds that this plan removes (an unset path_rules clears them, typically after an import).
	if !replaced && !plan.PathRules.IsUnknown() {
		if gone := removedRules(pathRulesBody(state.PathRules), pathRulesBody(plan.PathRules), func(r pathRule) bool { return r.Action == "restrict" },
			func(r pathRule) string { return r.Path }); len(gone) > 0 {
			resp.Diagnostics.AddAttributeWarning(path.Root("path_rules"), "Restrict rules will be removed",
				fmt.Sprintf("This plan removes the restrict rules of %s, which AuthProxy holds now: those paths will need only "+
					"the site's own access policies. path_rules not set means none; add them to the configuration to keep them.",
					strings.Join(gone, ", ")))
		}
	}
	// A base path move with new restrict rules under the old base path: AuthProxy refuses those until the backend has
	// moved, so they are unrestricted between the two writes.
	if !replaced && known(plan.BackendURL) && !plan.PathRules.IsUnknown() && plan.Tunnel.IsNull() &&
		urlPath(plan.BackendURL.ValueString()) != urlPath(state.BackendURL.ValueString()) {
		var late []string
		for _, r := range removedRules(pathRulesBody(plan.PathRules), pathRulesBody(state.PathRules),
			func(r pathRule) bool { return r.Action == "restrict" && underBase(r.Path, apiBase(*state)) }, func(r pathRule) string { return r.Path }) {
			late = append(late, r)
		}
		if len(late) > 0 {
			resp.Diagnostics.AddAttributeWarning(path.Root("path_rules"), "New restrict rules apply after the backend moves",
				fmt.Sprintf("AuthProxy refuses %s while the backend base path is %s, so these restrict rules are written after "+
					"backend_url: between the two writes those paths need only the site's own access policies. To avoid the gap, "+
					"turn the site off (enabled = false) for this apply, or move the backend first.", strings.Join(late, ", "), apiBase(*state)))
		}
	}
	resp.Diagnostics.Append(resp.Plan.Set(ctx, &plan)...)
}

// apiBase: an api site's backend base path, lower case, without its trailing / ("" for none or another type).
func apiBase(m siteModel) string {
	if m.SiteType.ValueString() != "api" || !known(m.BackendURL) || !hasPath(m.BackendURL.ValueString()) {
		return ""
	}
	return strings.ToLower(strings.TrimRight(urlPath(m.BackendURL.ValueString()), "/"))
}

// underBase: a rule path the base path would make AuthProxy refuse (path-rules.ts: relative paths only).
func underBase(rulePath, base string) bool {
	p := strings.ToLower(strings.TrimPrefix(rulePath, "="))
	return base != "" && (p == base || strings.HasPrefix(p, base+"/"))
}

// removedRules: the labels of the held rules (those keep() selects) that the planned list doesn't have, compared in
// AuthProxy's normal form.
func removedRules[T any](held, planned []T, keep func(T) bool, label func(T) string) []string {
	canon := func(r T) string {
		switch v := any(r).(type) {
		case pathRule:
			return canonicalPathRules([]pathRule{v})
		case toolRule:
			return canonicalToolRules([]toolRule{v})
		}
		return ""
	}
	want := map[string]bool{}
	for _, r := range planned {
		want[canon(r)] = true
	}
	var out []string
	for _, r := range held {
		if keep(r) && !want[canon(r)] {
			out = append(out, label(r))
		}
	}
	return out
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
	m.PathRules = pathRulesValue(v.PathRules, m.PathRules)
	m.PublicRequestsPerMinute = num(v.PublicRequestsPerMinute, defaultPublicRequestsPerMinute)
	m.App = types.StringValue(noApp)
	if v.App != nil && *v.App != "" {
		m.App = types.StringValue(*v.App)
	}
	m.AppAddress = str(v.AppAddress)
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
	enabledChange := known(plan.Enabled) && !plan.Enabled.Equal(cur.Enabled)
	if enabledChange && !plan.Enabled.ValueBool() {
		// Off first: the site stops serving before anything else changes (a new site never serves).
		add(http.MethodPost, "enabled", map[string]any{"enabled": false})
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
		// Path rules match what the backend receives (the base path removed): moving the base path with new restrict
		// rules would leave the new paths unrestricted between the two writes. The held rules plus the new restrict
		// rules go first, the final list after the backend (#12 review).
		if !plan.PathRules.IsUnknown() && urlPath(plan.BackendURL.ValueString()) != urlPath(cur.BackendURL.ValueString()) {
			held := pathRulesBody(cur.PathRules)
			union := append([]pathRule{}, held...)
			for _, r := range pathRulesBody(plan.PathRules) {
				// AuthProxy refuses a path under the current base path (the plan warns about those).
				if r.Action == "restrict" && !underBase(r.Path, apiBase(cur)) &&
					len(removedRules([]pathRule{r}, held, func(pathRule) bool { return true }, func(pathRule) string { return "" })) > 0 {
					union = append(union, r)
				}
			}
			if len(union) > len(held) {
				add(http.MethodPatch, "path-rules", map[string]any{"rules": union})
			}
		}
		add(http.MethodPatch, "backend", map[string]any{"backendUrl": plan.BackendURL.ValueString()})
	}
	if known(plan.App) && !plan.App.Equal(cur.App) {
		// Only the record: the settings an app needs are this resource's own attributes.
		b := map[string]any{"app": nil, "applySettings": false}
		if a := plan.App.ValueString(); a != noApp {
			b["app"] = a
		}
		add(http.MethodPatch, "app", b)
	}
	if known(plan.AppAddress) && !plan.AppAddress.Equal(cur.AppAddress) {
		add(http.MethodPatch, "app-address", map[string]any{"appAddress": plan.AppAddress.ValueString()})
	}
	if !plan.PathRules.IsUnknown() && (canonicalPathRules(pathRulesBody(plan.PathRules)) != canonicalPathRules(pathRulesBody(cur.PathRules)) ||
		(known(plan.PublicRequestsPerMinute) && !plan.PublicRequestsPerMinute.Equal(cur.PublicRequestsPerMinute))) {
		b := map[string]any{"rules": pathRulesBody(plan.PathRules)}
		if known(plan.PublicRequestsPerMinute) {
			b["publicRequestsPerMinute"] = plan.PublicRequestsPerMinute.ValueInt64()
		}
		add(http.MethodPatch, "path-rules", b)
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
	if enabledChange && plan.Enabled.ValueBool() {
		add(http.MethodPost, "enabled", map[string]any{"enabled": true})
	}
	return out
}

func writeIndex(ws []siteWrite, segment string) int {
	for i, w := range ws {
		if w.segment == segment {
			return i
		}
	}
	return -1
}

// apply runs the writes against the site and returns what AuthProxy then holds. On a refused write it returns, best
// effort, what AuthProxy holds after the writes that passed (the view before them if that read fails too).
func (r *siteResource) apply(ctx context.Context, org string, plan *siteModel, cur siteView) (siteView, error) {
	written := 0
	revision := cur.PathRulesRevision // of the rules the writes below were made on; each write of them answers with the next
	run := func(w siteWrite) error {
		var rules struct {
			Site struct {
				Revision string `json:"pathRulesRevision"`
			} `json:"site"`
		}
		var out any
		if w.segment == "path-rules" {
			out = &rules
			if revision != "" {
				w.body["revision"] = revision
			}
		}
		if err := r.data.client.Do(ctx, w.method, r.path(org, cur.Slug, w.segment), nil, w.body, out); err != nil {
			var apiErr *client.APIError
			if errors.As(err, &apiErr) && apiErr.Code == "public_path_token_exchange" {
				return fmt.Errorf("%s: %w. In Terraform: switch authproxy_site_backend_auth off token_exchange in an earlier "+
					"apply, then add the public path rules", w.segment, err)
			}
			return fmt.Errorf("%s: %w", w.segment, err)
		}
		if w.segment == "path-rules" {
			revision = rules.Site.Revision
		}
		written++
		return nil
	}
	failed := func(err error) (siteView, error) {
		if written > 0 {
			err = partlyWritten{err}
		}
		if v, getErr := r.get(ctx, org, cur.Slug); getErr == nil {
			return v, err
		}
		return cur, err
	}
	var current siteModel
	current.fromView(org, cur)
	ws := r.writes(*plan, current)
	if t := writeIndex(ws, "type"); t >= 0 {
		// Turning the site off comes first; to web, the backend before the type (AuthProxy refuses web while the stored
		// backend has a path); otherwise the type before the backend (a web site's backend can't have a path). To mcp, the
		// path rules before the type (AuthProxy refuses mcp while the site has some).
		first := append([]siteWrite{}, ws[:t]...)
		if b := writeIndex(ws, "backend"); b >= 0 && plan.SiteType.ValueString() == "web" {
			if b > t+1 && ws[b-1].segment == "path-rules" {
				first = append(first, ws[b-1]) // the held + new restrict rules, before the backend moves
			}
			first = append(first, ws[b])
		}
		if tn := writeIndex(ws, "tunnel"); tn >= 0 && plan.SiteType.ValueString() == "web" {
			first = append(first, ws[tn]) // a move to the tunnel drops a backend path too
		}
		if p := writeIndex(ws, "path-rules"); p >= 0 && plan.SiteType.ValueString() == "mcp" {
			first = append(first, ws[p])
		}
		for _, w := range append(first, ws[t]) {
			if err := run(w); err != nil {
				return failed(err)
			}
		}
		// The rest against what the type left (leaving mcp / web turns MCP Apps / ID-JAG off).
		next, err := r.get(ctx, org, cur.Slug)
		if err != nil {
			return cur, err
		}
		// `revision` stays the one our own writes left. A change somebody made since the first read isn't adopted either.
		if err := siteChangedInType(org, next, current, *plan); err != nil {
			return next, partlyWritten{err}
		}
		current.fromView(org, next)
		ws = r.writes(*plan, current)
	}
	for _, w := range ws {
		if err := run(w); err != nil {
			return failed(err)
		}
	}
	return r.get(ctx, org, cur.Slug)
}

// keepCreateOnly: the create-only attributes as `from` has them (AuthProxy holds neither the option nor the initial
// providers, and the template it holds is the creation's, not the configuration's).
func (m *siteModel) keepCreateOnly(from siteModel) {
	m.Template, m.TemplateOption, m.InitialIdentityProviders = from.Template, from.TemplateOption, from.InitialIdentityProviders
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
	view, err := r.apply(ctx, org, &plan, out.Site)
	if err != nil {
		// A write refused after the create (a switch the caller's role can't change, a feature off on this deployment, …).
		// Kept in state, the site would be tainted and every apply would replace it and be refused again: delete it
		// instead, and leave nothing in state.
		slug := out.Site.Slug
		delErr := r.data.client.Do(ctx, http.MethodDelete, r.path(org, slug), url.Values{"confirm": {out.Site.Name}}, nil, nil)
		if delErr != nil && !client.IsNotFound(delErr) {
			addError(&resp.Diagnostics, "Created the site, but could not apply its settings; deleting it failed too: delete "+
				org+"/"+slug+" in the dashboard (or ask an owner or admin), or import it", err)
			return
		}
		addError(&resp.Diagnostics, "Could not apply the site's settings (it was created, then deleted)", err)
		return
	}
	keep := plan
	keep.InitialIdentityProviders = cfgOrDefaultProviders(plan.InitialIdentityProviders)
	plan.fromView(org, view)
	plan.keepCreateOnly(keep)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
	resp.Diagnostics.Append(resp.Identity.Set(ctx, entityIdentity(org, view.Slug))...)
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
		removeGone(ctx, resp, map[string]string{"organization": org, "slug": slug})
		return
	}
	if err == nil {
		if f := unknownPathRuleField(view.PathRules); f != "" {
			err = unknownRuleFieldError(f)
		}
	}
	if err != nil {
		addError(&resp.Diagnostics, "Could not read the site", err)
		return
	}
	keep := state
	state.fromView(org, view)
	if !keep.Template.IsNull() {
		state.keepCreateOnly(keep)
	} else {
		// After an import (or for a site made without one) the template is AuthProxy's; afterwards it stays as configured.
		state.TemplateOption, state.InitialIdentityProviders = keep.TemplateOption, keep.InitialIdentityProviders
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
	resp.Diagnostics.Append(resp.Identity.Set(ctx, entityIdentity(org, slug))...)
}

// siteChanged: an error when the site's settings aren't what the last refresh read (they have no version in the API). What
// other resources write (backend authentication, Code Mode) or AuthProxy derives (the address) isn't compared: it may
// change in the same apply.
func siteChanged(org string, cur siteView, state, plan siteModel) error {
	now := state
	now.fromView(org, cur)
	rules := now.PathRules
	if !plan.PathRules.IsUnknown() && canonicalPathRules(pathRulesBody(rules)) == canonicalPathRules(pathRulesBody(plan.PathRules)) {
		rules = plan.PathRules // the same rules in another spelling
	}
	return changedAttributes(siteValues(state, now, plan, rules))
}

// siteChangedInType: the same after the writes around a type change: what they changed is as planned, except the path rules
// (their revision guards them) and what AuthProxy turns off with the type.
func siteChangedInType(org string, next siteView, before, plan siteModel) error {
	now := before
	now.fromView(org, next)
	for _, s := range []struct{ now, before *types.Bool }{{&now.McpApps, &before.McpApps}, {&now.IDJag, &before.IDJag}} {
		if !s.now.ValueBool() {
			*s.now = *s.before
		}
	}
	values := siteValues(before, now, plan, now.PathRules)
	return changedAttributes(slices.DeleteFunc(values, func(v attributeValues) bool { return v.name == "path_rules" }))
}

// siteValues: the settings compared; rules is what AuthProxy holds now, in the plan's or the state's spelling.
func siteValues(state, now, plan siteModel, rules types.List) []attributeValues {
	backendURL := now.BackendURL
	if plan.BackendURL.IsUnknown() && now.Tunnel.Equal(plan.Tunnel) {
		backendURL = state.BackendURL // it follows the tunnel, which already is as planned
	}
	return []attributeValues{
		{"site_type", state.SiteType, now.SiteType, plan.SiteType},
		{"backend_url", state.BackendURL, backendURL, plan.BackendURL},
		{"tunnel", state.Tunnel, now.Tunnel, plan.Tunnel},
		{"enabled", state.Enabled, now.Enabled, plan.Enabled},
		{"app", state.App, now.App, plan.App},
		{"app_address", state.AppAddress, now.AppAddress, plan.AppAddress},
		{"session_duration", state.SessionDuration, now.SessionDuration, plan.SessionDuration},
		{"session_refresh", state.SessionRefresh, now.SessionRefresh, plan.SessionRefresh},
		{"session_max_lifetime", state.SessionMaxLifetime, now.SessionMaxLifetime, plan.SessionMaxLifetime},
		{"attribute_max_age", state.AttributeMaxAge, now.AttributeMaxAge, plan.AttributeMaxAge},
		{"cimd_enabled", state.CimdEnabled, now.CimdEnabled, plan.CimdEnabled},
		{"dcr_enabled", state.DcrEnabled, now.DcrEnabled, plan.DcrEnabled},
		{"cimd_allowed_hosts", state.CimdAllowedHosts, now.CimdAllowedHosts, plan.CimdAllowedHosts},
		{"mcp_apps", state.McpApps, now.McpApps, plan.McpApps},
		{"id_jag", state.IDJag, now.IDJag, plan.IDJag},
		{"access_requests", state.AccessRequests, now.AccessRequests, plan.AccessRequests},
		{"identity_assertion", state.IdentityAssertion, now.IdentityAssertion, plan.IdentityAssertion},
		{"path_rules", state.PathRules, rules, plan.PathRules},
		{"public_requests_per_minute", state.PublicRequestsPerMinute, now.PublicRequestsPerMinute, plan.PublicRequestsPerMinute},
	}
}

func (r *siteResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state siteModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	org, slug := plan.Organization.ValueString(), plan.Slug.ValueString()
	cur, err := r.get(ctx, org, slug)
	if err == nil {
		if f := unknownPathRuleField(cur.PathRules); f != "" {
			err = unknownRuleFieldError(f)
		}
	}
	if err == nil {
		err = siteChanged(org, cur, state, plan)
	}
	if err != nil {
		addError(&resp.Diagnostics, "Could not update the site", err)
		return
	}
	view, err := r.apply(ctx, org, &plan, cur)
	keep := plan
	plan.fromView(org, view)
	plan.keepCreateOnly(keep)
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
