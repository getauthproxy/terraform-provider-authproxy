package provider

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/setdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/setplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/getauthproxy/terraform-provider-authproxy/internal/client"
)

var accountPathRE = regexp.MustCompile(`^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*$`)

// authproxy_connection_provider: the OAuth client through which each end user connects their own third-party account, the
// registry's connection_providers_create / _get / _update / _delete (x-resources `connection_provider`, key `provider`;
// ADR-049). An update sends only what changes: most fields invalidate people's connections when they change (AuthProxy asks
// for confirmInvalidate), and one AuthProxy discovered itself (ADR-065) takes only a few.

type connectionProviderResource struct{ data *providerData }

func newConnectionProviderResource() resource.Resource { return &connectionProviderResource{} }

var (
	_ resource.ResourceWithConfigure      = (*connectionProviderResource)(nil)
	_ resource.ResourceWithImportState    = (*connectionProviderResource)(nil)
	_ resource.ResourceWithIdentity       = (*connectionProviderResource)(nil)
	_ resource.ResourceWithModifyPlan     = (*connectionProviderResource)(nil)
	_ resource.ResourceWithValidateConfig = (*connectionProviderResource)(nil)
)

type connectionProviderModel struct {
	ID                    types.String `tfsdk:"id"`
	Organization          types.String `tfsdk:"organization"`
	Slug                  types.String `tfsdk:"slug"`
	Name                  types.String `tfsdk:"name"`
	Description           types.String `tfsdk:"description"`
	Template              types.String `tfsdk:"template"`
	ClientID              types.String `tfsdk:"client_id"`
	ClientSecretWO        types.String `tfsdk:"client_secret_wo"`
	ClientSecretWOVersion types.Int64  `tfsdk:"client_secret_wo_version"`
	SecretConfigured      types.Bool   `tfsdk:"secret_configured"`
	Scopes                types.Set    `tfsdk:"scopes"`
	AllowedHosts          types.Set    `tfsdk:"allowed_hosts"`
	Tenant                types.String `tfsdk:"tenant"`
	Enabled               types.Bool   `tfsdk:"enabled"`
	AuthorizationEndpoint types.String `tfsdk:"authorization_endpoint"`
	TokenEndpoint         types.String `tfsdk:"token_endpoint"`
	RevocationEndpoint    types.String `tfsdk:"revocation_endpoint"`
	Issuer                types.String `tfsdk:"issuer"`
	ClientAuth            types.String `tfsdk:"client_auth"`
	ExtraAuthorizeParams  types.Map    `tfsdk:"extra_authorize_params"`
	Account               types.Object `tfsdk:"account"`
	ConfirmInvalidate     types.Bool   `tfsdk:"confirm_invalidate"`
	ConnectionProviderID  types.String `tfsdk:"connection_provider_id"`
	RedirectURI           types.String `tfsdk:"redirect_uri"`
}

var connectionAccountAttrTypes = map[string]attr.Type{"endpoint": types.StringType, "id_path": types.StringType, "label_path": types.StringType}

type connectionProviderView struct {
	ID               string  `json:"id"`
	Slug             string  `json:"slug"`
	Name             string  `json:"name"`
	Description      *string `json:"description"`
	Template         *string `json:"template"`
	SecretConfigured bool    `json:"secretConfigured"`
	Enabled          bool    `json:"enabled"`
	RedirectURI      string  `json:"redirectUri"`
	UpdatedAt        *string `json:"updatedAt"`
	Config           struct {
		AuthorizationEndpoint string `json:"authorizationEndpoint"`
		TokenEndpoint         string `json:"tokenEndpoint"`
		Revocation            struct {
			Style    string  `json:"style"`
			Endpoint *string `json:"endpoint"`
		} `json:"revocation"`
		Issuer               *string           `json:"issuer"`
		ClientID             string            `json:"clientId"`
		ClientAuth           string            `json:"clientAuth"`
		Scopes               []string          `json:"scopes"`
		AllowedHosts         []string          `json:"allowedHosts"`
		ExtraAuthorizeParams map[string]string `json:"extraAuthorizeParams"`
		Account              *struct {
			Endpoint  string `json:"endpoint"`
			IDPath    string `json:"idPath"`
			LabelPath string `json:"labelPath"`
		} `json:"account"`
		Tenant *string `json:"tenant"`
	} `json:"config"`
}

type connectionProviderEnvelope struct {
	ConnectionProvider connectionProviderView `json:"connectionProvider"`
}

func (r *connectionProviderResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_connection_provider"
}

// allowedHost: a host, or `*.` and a host, in lower case; AuthProxy refuses public suffixes and its own hosts.
func allowedHost() stringRule {
	return stringRule{desc: "a host name, or *.example.com", check: func(v string) string {
		if msg := lowerTrimmed(256).check(v); msg != "" {
			return msg
		}
		if strings.ContainsAny(v, "/:@ ") || strings.Contains(strings.TrimPrefix(v, "*."), "*") {
			return "must be a host name (or *.example.com), without a scheme, port or path"
		}
		return ""
	}}
}

func (r *connectionProviderResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	replace := []planmodifier.String{stringplanmodifier.RequiresReplace(), stringplanmodifier.UseStateForUnknown()}
	keep := []planmodifier.String{stringplanmodifier.UseStateForUnknown()}
	custom := func(desc string) schema.StringAttribute {
		return schema.StringAttribute{Optional: true, Validators: []validator.String{httpsURL()}, MarkdownDescription: "Without `template`: " + desc}
	}
	resp.Schema = schema.Schema{
		MarkdownDescription: "An OAuth client through which each person connects their own GitHub, Google, Microsoft, Slack or other account, so " +
			"that AuthProxy calls an MCP server or API with that person's token (`user_connection` of `authproxy_mcp_server`). Owners and " +
			"admins only. The client secret is write-only: it never goes to state.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{Computed: true, PlanModifiers: keep,
				MarkdownDescription: "`<organization>/<slug>`, also the import id."},
			"organization": schema.StringAttribute{Optional: true, Computed: true, PlanModifiers: replace,
				Validators:          []validator.String{slugValue()},
				MarkdownDescription: "The organization's slug; the provider's `organization` when not set. Changing it replaces the provider: a new `redirect_uri`, and everyone connects again."},
			"slug": schema.StringAttribute{Optional: true, Computed: true, PlanModifiers: replace,
				Validators:          []validator.String{slugValue()},
				MarkdownDescription: "Its slug in the organization; made from `name` when not set. Changing it replaces the provider: a new `redirect_uri`, and everyone connects again."},
			"name": schema.StringAttribute{Required: true, Validators: []validator.String{trimmedText(1, 100)},
				MarkdownDescription: "Shown to people when they connect their account."},
			"description": schema.StringAttribute{Optional: true, Computed: true, Default: stringdefault.StaticString(""),
				Validators: []validator.String{trimmedText(0, 500)}, MarkdownDescription: "Free text; empty when not set."},
			"template": schema.StringAttribute{Optional: true, PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
				Validators: []validator.String{oneOf("github", "google", "microsoft", "slack")},
				MarkdownDescription: "`github`, `google`, `microsoft` or `slack`: AuthProxy knows its endpoints and API hosts. Not set: any other " +
					"OAuth provider, with the endpoints given here. Changing it replaces the provider."},
			"client_id": schema.StringAttribute{Optional: true, Computed: true, PlanModifiers: keep, Validators: []validator.String{oneLineText(512)},
				MarkdownDescription: "The OAuth client id. Its app needs `redirect_uri`, known only once this resource exists: leave it out of the " +
					"first apply, register the app, then set it. Not set: AuthProxy's is left as it is."},
			"client_secret_wo": schema.StringAttribute{Optional: true, WriteOnly: true, Sensitive: true, Validators: []validator.String{secretText(4096)},
				MarkdownDescription: "The client secret. **Write-only** (Terraform 1.11+): never stored in state. Sent on create, when AuthProxy " +
					"holds none, and when `client_secret_wo_version`, `client_id`, an endpoint, `issuer` or `tenant` changes."},
			"client_secret_wo_version": schema.Int64Attribute{Optional: true, MarkdownDescription: "Change it to send `client_secret_wo` again (a rotation)."},
			"secret_configured":        schema.BoolAttribute{Computed: true, MarkdownDescription: "Whether AuthProxy holds a client secret."},
			"scopes": schema.SetAttribute{ElementType: types.StringType, Optional: true, Computed: true,
				PlanModifiers:       []planmodifier.Set{setplanmodifier.UseStateForUnknown()},
				Validators:          []validator.Set{eachString{rule: oauthScope(), max: 50}},
				MarkdownDescription: "What people are asked to consent to; the template's own when created without. Removing it from the configuration keeps the current ones."},
			"allowed_hosts": schema.SetAttribute{ElementType: types.StringType, Optional: true, Computed: true,
				Default:    setdefault.StaticValue(types.SetValueMust(types.StringType, []attr.Value{})),
				Validators: []validator.Set{eachString{rule: allowedHost(), max: 20}},
				MarkdownDescription: "The only hosts that ever receive people's tokens (`api.example.com`, or `*.example.com` for one level below). " +
					"With `template`: added to its own API hosts. Without: the whole list, at least one."},
			"tenant": schema.StringAttribute{Optional: true, Computed: true, Validators: []validator.String{lowerTrimmed(253)},
				MarkdownDescription: "`microsoft`: `organizations` (when not set), `common`, `consumers`, a tenant id or a verified domain."},
			"enabled": schema.BoolAttribute{Optional: true, Computed: true, Default: booldefault.StaticBool(true),
				MarkdownDescription: "`false`: nobody can connect, and connected accounts aren't used."},
			"authorization_endpoint": custom("the authorization endpoint. Required."),
			"token_endpoint":         custom("the token endpoint, on the same registrable domain as the authorization endpoint or the issuer. Required."),
			"revocation_endpoint":    custom("the token revocation endpoint (RFC 7009), same rule. Not set: a disconnect only deletes AuthProxy's copy."),
			"issuer":                 custom("the issuer the authorization response must name (RFC 9207)."),
			"client_auth": schema.StringAttribute{Optional: true, Computed: true, Validators: []validator.String{oneOf("client_secret_basic", "client_secret_post", "none")},
				MarkdownDescription: "Without `template`: `client_secret_basic` (when not set), `client_secret_post`, or `none` (a public client without a secret)."},
			"extra_authorize_params": schema.MapAttribute{Optional: true, ElementType: types.StringType,
				Validators: []validator.Map{eachMapValue{rule: oneLineText(512), max: 7,
					key: oneOf("access_type", "prompt", "owner", "user_scope", "audience", "resource", "include_granted_scopes")}},
				MarkdownDescription: "Without `template`: extra parameters of the authorization request: `access_type`, `prompt`, `owner`, `user_scope`, `audience`, `resource`, `include_granted_scopes`."},
			"account": schema.SingleNestedAttribute{Optional: true,
				MarkdownDescription: "Without `template`: where AuthProxy reads which account a person connected, to show it to them.",
				Attributes: map[string]schema.Attribute{
					"endpoint": schema.StringAttribute{Required: true, Validators: []validator.String{httpsURL()},
						MarkdownDescription: "A URL that answers JSON to the person's token, on one of `allowed_hosts`."},
					"id_path":    schema.StringAttribute{Required: true, Validators: []validator.String{matches(accountPathRE, "a dot path such as data.id")}, MarkdownDescription: "Path of the account's id, such as `data.id`."},
					"label_path": schema.StringAttribute{Required: true, Validators: []validator.String{matches(accountPathRE, "a dot path such as data.id")}, MarkdownDescription: "Path of the name to show."},
				}},
			"confirm_invalidate": schema.BoolAttribute{Optional: true,
				MarkdownDescription: "`true` accepts that a change disconnects everyone connected (a new `client_id`, `scopes`, endpoint, `issuer`, `tenant`, " +
					"`account` or added host): their tokens are revoked and they connect again. Without it, AuthProxy refuses such a change while anyone is connected."},
			"connection_provider_id": schema.StringAttribute{Computed: true, PlanModifiers: keep, MarkdownDescription: "AuthProxy's internal id."},
			"redirect_uri": schema.StringAttribute{Computed: true, PlanModifiers: keep,
				MarkdownDescription: "The exact redirect URI to register at the provider."},
		},
	}
}

func (r *connectionProviderResource) IdentitySchema(_ context.Context, _ resource.IdentitySchemaRequest, resp *resource.IdentitySchemaResponse) {
	resp.IdentitySchema = entityIdentitySchema()
}

func (r *connectionProviderResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if data := configureData(req, resp); data != nil {
		r.data = data
	}
}

func (r *connectionProviderResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var c connectionProviderModel
	if resp.Diagnostics.Append(req.Config.Get(ctx, &c)...); resp.Diagnostics.HasError() || c.Template.IsUnknown() {
		return
	}
	bad := func(name, summary, msg string) { resp.Diagnostics.AddAttributeError(path.Root(name), summary, msg) }
	if known(c.Tenant) && c.Template.ValueString() != "microsoft" {
		bad("tenant", "Invalid value", "goes with template = \"microsoft\"")
	}
	if c.ClientAuth.ValueString() == "none" && known(c.ClientSecretWO) {
		bad("client_secret_wo", "Invalid value", "a client without a secret (client_auth = \"none\") sends none: remove it, or choose how to send it")
	}
	if c.Template.IsNull() {
		for name, v := range map[string]attr.Value{"authorization_endpoint": c.AuthorizationEndpoint, "token_endpoint": c.TokenEndpoint} {
			if v.IsNull() {
				bad(name, "Missing value", "is required without a template")
			}
		}
		if !c.AllowedHosts.IsUnknown() && len(c.AllowedHosts.Elements()) == 0 {
			bad("allowed_hosts", "Missing value", "give at least one host without a template: the API hosts that people's tokens are for")
		}
		return
	}
	for name, v := range map[string]attr.Value{"authorization_endpoint": c.AuthorizationEndpoint, "token_endpoint": c.TokenEndpoint, "revocation_endpoint": c.RevocationEndpoint,
		"issuer": c.Issuer, "client_auth": c.ClientAuth, "extra_authorize_params": c.ExtraAuthorizeParams, "account": c.Account} {
		if known(v) {
			bad(name, "Invalid value", "is set by the template: remove it, or the template")
		}
	}
}

// secretBound: whether a change moves the secret to another client or endpoint: AuthProxy then forgets the stored one, or it
// belongs to the old client.
func (m *connectionProviderModel) secretBound(from *connectionProviderModel) bool {
	for _, p := range [][2]types.String{{m.ClientID, from.ClientID}, {m.AuthorizationEndpoint, from.AuthorizationEndpoint}, {m.TokenEndpoint, from.TokenEndpoint},
		{m.RevocationEndpoint, from.RevocationEndpoint}, {m.Issuer, from.Issuer}, {m.Tenant, from.Tenant}} {
		if !p[0].Equal(p[1]) {
			return true
		}
	}
	return false
}

// boundUnknown: one of them is known only after the apply.
func (m *connectionProviderModel) boundUnknown() bool {
	return slices.ContainsFunc([]types.String{m.ClientID, m.AuthorizationEndpoint, m.TokenEndpoint, m.RevocationEndpoint, m.Issuer, m.Tenant}, types.String.IsUnknown)
}

// forgetsSecret: as secretBound, for the changes after which AuthProxy drops the stored secret.
func (m *connectionProviderModel) forgetsSecret(from *connectionProviderModel) bool {
	same := *from
	same.ClientID = m.ClientID
	return m.secretBound(&same)
}

func (r *connectionProviderResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	planOrganization(ctx, r.data, req, resp, "connection_provider_id", "redirect_uri")
	if req.Plan.Raw.IsNull() || resp.Diagnostics.HasError() {
		return
	}
	var cfg, plan, state connectionProviderModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	resp.Diagnostics.Append(resp.Plan.Get(ctx, &plan)...)
	creating := req.State.Raw.IsNull()
	if !creating {
		resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	}
	if resp.Diagnostics.HasError() {
		return
	}
	if cfg.Tenant.IsNull() && !plan.Template.IsUnknown() {
		plan.Tenant = types.StringNull()
		if plan.Template.ValueString() == "microsoft" {
			plan.Tenant = types.StringValue("organizations")
		}
	}
	if cfg.ClientAuth.IsNull() && !plan.Template.IsUnknown() {
		plan.ClientAuth = types.StringNull()
		if plan.Template.IsNull() {
			plan.ClientAuth = types.StringValue("client_secret_basic")
		}
	}
	if creating && cfg.ClientID.IsNull() {
		plan.ClientID = types.StringValue("") // none yet
	}
	due := creating || plan.secretBound(&state) || !plan.ClientSecretWOVersion.Equal(state.ClientSecretWOVersion) || !state.SecretConfigured.ValueBool()
	forgets := !creating && plan.forgetsSecret(&state)
	switch {
	case known(cfg.ClientSecretWO):
		plan.SecretConfigured = types.BoolValue(true)
	case cfg.ClientSecretWO.IsUnknown() && due, !creating && plan.boundUnknown():
		plan.SecretConfigured = types.BoolUnknown()
	case creating || forgets:
		plan.SecretConfigured = types.BoolValue(false)
	default:
		plan.SecretConfigured = state.SecretConfigured
	}
	resp.Diagnostics.Append(resp.Plan.Set(ctx, &plan)...)
	if creating {
		return
	}
	switch {
	case forgets && state.SecretConfigured.ValueBool() && cfg.ClientSecretWO.IsNull():
		resp.Diagnostics.AddWarning("AuthProxy forgets the client secret", "An endpoint, the issuer or the tenant changes: the stored secret isn't "+
			"sent to a new place. Give client_secret_wo, or set it in the dashboard afterwards.")
	case forgets && !cfg.ClientSecretWO.IsNull() && plan.ClientSecretWOVersion.Equal(state.ClientSecretWOVersion):
		resp.Diagnostics.AddWarning("client_secret_wo is sent with the new endpoint", "AuthProxy needs the client secret again with a new endpoint, "+
			"issuer or tenant, so this apply sends the configured one there. Make sure it is meant for it.")
	}
	if plan.ConfirmInvalidate.ValueBool() && !reflect.DeepEqual(versionedFields(&plan), versionedFields(&state)) {
		resp.Diagnostics.AddWarning("Everyone connected may have to connect again", "confirm_invalidate is true, and this plan changes what people "+
			"consented to or where their tokens go: AuthProxy revokes the connections made through this provider.")
	}
}

// versionedFields: what invalidates connections when it changes (a host only when it is added, which this doesn't tell).
func versionedFields(m *connectionProviderModel) []string {
	out := []string{}
	for _, v := range []attr.Value{m.ClientID, m.Scopes, m.AllowedHosts, m.Tenant, m.AuthorizationEndpoint, m.TokenEndpoint, m.RevocationEndpoint, m.Issuer} {
		out = append(out, v.String())
	}
	if known(m.Account) {
		out = append(out, m.Account.Attributes()["endpoint"].String(), m.Account.Attributes()["id_path"].String())
	}
	return out
}

// fields: the resource's settings as the API takes them. Those a template sets are left out.
func (m *connectionProviderModel) fields() map[string]any {
	b := map[string]any{"name": m.Name.ValueString(), "description": m.Description.ValueString(), "enabled": m.Enabled.ValueBool(),
		"allowedHosts": sortedCopy(setStrings(m.AllowedHosts))}
	if known(m.ClientID) {
		b["clientId"] = m.ClientID.ValueString()
	}
	if known(m.Scopes) {
		b["scopes"] = sortedCopy(setStrings(m.Scopes))
	}
	if known(m.Tenant) {
		b["tenant"] = m.Tenant.ValueString()
	}
	if !m.Template.IsNull() {
		return b
	}
	b["authorizationEndpoint"], b["tokenEndpoint"] = m.AuthorizationEndpoint.ValueString(), m.TokenEndpoint.ValueString()
	b["issuer"], b["clientAuth"] = nullable(m.Issuer), m.ClientAuth.ValueString()
	b["revocation"] = map[string]any{"style": "none"}
	if !m.RevocationEndpoint.IsNull() {
		b["revocation"] = map[string]any{"style": "rfc7009", "endpoint": m.RevocationEndpoint.ValueString()}
	}
	extra := map[string]string{}
	for k, v := range m.ExtraAuthorizeParams.Elements() {
		extra[k] = v.(types.String).ValueString()
	}
	b["extraAuthorizeParams"], b["account"] = extra, nil
	if !m.Account.IsNull() {
		b["account"] = map[string]any{"endpoint": objString(m.Account, "endpoint").ValueString(), "idPath": objString(m.Account, "id_path").ValueString(),
			"labelPath": objString(m.Account, "label_path").ValueString()}
	}
	return b
}

// fromView copies what AuthProxy holds; pinned are the template's own API hosts, which allowed_hosts leaves out unless the
// configuration names them too.
func (m *connectionProviderModel) fromView(org string, v connectionProviderView, pinned []string) {
	listed := setStrings(m.AllowedHosts)
	m.Organization, m.Slug, m.ID = types.StringValue(org), types.StringValue(v.Slug), types.StringValue(org+"/"+v.Slug)
	m.ConnectionProviderID, m.RedirectURI = types.StringValue(v.ID), types.StringValue(v.RedirectURI)
	m.Name, m.Description = types.StringValue(v.Name), types.StringValue("")
	if v.Description != nil {
		m.Description = types.StringValue(*v.Description)
	}
	c := v.Config
	m.Template, m.ClientID, m.Tenant = optString(v.Template), types.StringValue(c.ClientID), optString(c.Tenant)
	m.SecretConfigured, m.Enabled, m.Scopes = types.BoolValue(v.SecretConfigured), types.BoolValue(v.Enabled), stringSet(c.Scopes)
	hosts := []string{}
	for _, h := range c.AllowedHosts {
		if !slices.Contains(pinned, h) || slices.Contains(listed, h) {
			hosts = append(hosts, h)
		}
	}
	m.AllowedHosts, m.ClientSecretWO = stringSet(hosts), types.StringNull()
	m.AuthorizationEndpoint, m.TokenEndpoint, m.RevocationEndpoint = types.StringNull(), types.StringNull(), types.StringNull()
	m.Issuer, m.ClientAuth = types.StringNull(), types.StringNull()
	noExtra := types.MapNull(types.StringType)
	if known(m.ExtraAuthorizeParams) && len(m.ExtraAuthorizeParams.Elements()) == 0 {
		noExtra = m.ExtraAuthorizeParams // {} is none, too
	}
	m.ExtraAuthorizeParams, m.Account = types.MapNull(types.StringType), types.ObjectNull(connectionAccountAttrTypes)
	if v.Template != nil {
		return
	}
	m.AuthorizationEndpoint, m.TokenEndpoint = types.StringValue(c.AuthorizationEndpoint), types.StringValue(c.TokenEndpoint)
	m.RevocationEndpoint, m.Issuer = optString(c.Revocation.Endpoint), optString(c.Issuer)
	m.ClientAuth, m.ExtraAuthorizeParams = types.StringValue(c.ClientAuth), noExtra
	if len(c.ExtraAuthorizeParams) > 0 {
		m.ExtraAuthorizeParams = stringMap(c.ExtraAuthorizeParams)
	}
	if c.Account != nil {
		m.Account = types.ObjectValueMust(connectionAccountAttrTypes, map[string]attr.Value{"endpoint": types.StringValue(c.Account.Endpoint),
			"id_path": types.StringValue(c.Account.IDPath), "label_path": types.StringValue(c.Account.LabelPath)})
	}
}

// pinnedHosts: a template's own API hosts, from AuthProxy's catalogue (they change there, not here).
func (r *connectionProviderResource) pinnedHosts(ctx context.Context, org string, template types.String) ([]string, error) {
	if template.IsNull() {
		return nil, nil
	}
	var out struct {
		Templates []struct {
			ID           string   `json:"id"`
			AllowedHosts []string `json:"allowedHosts"`
		} `json:"templates"`
	}
	if err := r.data.client.Do(ctx, http.MethodGet, client.Path("api", org, "connection-provider-templates"), nil, nil, &out); err != nil {
		return nil, err
	}
	for _, t := range out.Templates {
		if t.ID == template.ValueString() {
			return t.AllowedHosts, nil
		}
	}
	return nil, fmt.Errorf("AuthProxy doesn't list the template %q", template.ValueString())
}

func (r *connectionProviderResource) path(org string, slug ...string) string {
	return client.Path(append([]string{"api", org, "connection-providers"}, slug...)...)
}

func (r *connectionProviderResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan connectionProviderModel
	var secret types.String
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("client_secret_wo"), &secret)...)
	if resp.Diagnostics.HasError() {
		return
	}
	const action = "Could not create the connection provider"
	org := plan.Organization.ValueString()
	pinned, err := r.pinnedHosts(ctx, org, plan.Template) // before the create: nothing can fail between it and the state
	if err != nil {
		addError(&resp.Diagnostics, action, err)
		return
	}
	body := plan.fields()
	if s := plan.Slug.ValueString(); !plan.Slug.IsUnknown() && s != "" {
		body["slug"] = s
	}
	if !plan.Template.IsNull() {
		body["template"] = plan.Template.ValueString()
	}
	if body["issuer"] == nil {
		delete(body, "issuer")
	}
	if body["account"] == nil {
		delete(body, "account")
	}
	if !secret.IsNull() {
		body["clientSecret"] = secret.ValueString()
	}
	var out connectionProviderEnvelope
	if err := r.data.client.Do(ctx, http.MethodPost, r.path(org), nil, body, &out); err != nil {
		addError(&resp.Diagnostics, action, err)
		return
	}
	plan.fromView(org, out.ConnectionProvider, pinned)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
	resp.Diagnostics.Append(keepVersion(ctx, resp.Private, out.ConnectionProvider.UpdatedAt)...)
	resp.Diagnostics.Append(resp.Identity.Set(ctx, entityIdentity(org, out.ConnectionProvider.Slug))...)
}

func (r *connectionProviderResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state connectionProviderModel
	if resp.Diagnostics.Append(req.State.Get(ctx, &state)...); resp.Diagnostics.HasError() {
		return
	}
	org, slug := state.Organization.ValueString(), state.Slug.ValueString()
	var out connectionProviderEnvelope
	err := r.data.client.Do(ctx, http.MethodGet, r.path(org, slug), nil, nil, &out)
	if client.IsNotFound(err) {
		if err = goneOrError(ctx, r.data.client, org, "connection-providers", err); err == nil {
			removeGone(ctx, resp, map[string]string{"organization": org, "slug": slug})
			return
		}
	}
	var pinned []string
	if err == nil {
		pinned, err = r.pinnedHosts(ctx, org, optString(out.ConnectionProvider.Template))
	}
	if err != nil {
		addError(&resp.Diagnostics, "Could not read the connection provider", err)
		return
	}
	state.fromView(org, out.ConnectionProvider, pinned)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
	resp.Diagnostics.Append(keepVersion(ctx, resp.Private, out.ConnectionProvider.UpdatedAt)...)
	resp.Diagnostics.Append(resp.Identity.Set(ctx, entityIdentity(org, slug))...)
}

func (r *connectionProviderResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state connectionProviderModel
	var secret types.String
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("client_secret_wo"), &secret)...)
	if resp.Diagnostics.HasError() {
		return
	}
	org, slug := plan.Organization.ValueString(), plan.Slug.ValueString()
	body, before := plan.fields(), state.fields()
	for k, v := range before {
		if now, ok := body[k]; ok && reflect.DeepEqual(now, v) {
			delete(body, k)
		}
	}
	if !secret.IsNull() && (plan.secretBound(&state) || !plan.ClientSecretWOVersion.Equal(state.ClientSecretWOVersion) || !state.SecretConfigured.ValueBool()) {
		body["clientSecret"] = secret.ValueString()
	}
	if len(body) == 0 {
		// Only what Terraform keeps for itself changed (confirm_invalidate, a version without a secret).
		resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
		resp.Diagnostics.Append(resp.Identity.Set(ctx, entityIdentity(org, slug))...)
		return
	}
	if plan.ConfirmInvalidate.ValueBool() {
		body["confirmInvalidate"] = true
	}
	var out connectionProviderEnvelope
	pinned, err := r.pinnedHosts(ctx, org, plan.Template)
	if err == nil {
		err = expectVersion(ctx, req.Private, body)
	}
	if err == nil {
		err = r.data.client.Do(ctx, http.MethodPatch, r.path(org, slug), nil, body, &out)
	}
	if err != nil {
		var e *client.APIError
		if errors.As(err, &e) && e.Code == "invalidate_requires_confirmation" {
			err = fmt.Errorf("%w. In Terraform: set confirm_invalidate = true to accept it, and remove it after the apply", err)
		}
		addError(&resp.Diagnostics, "Could not update the connection provider", err)
		return
	}
	plan.fromView(org, out.ConnectionProvider, pinned)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
	resp.Diagnostics.Append(keepVersion(ctx, resp.Private, out.ConnectionProvider.UpdatedAt)...)
	resp.Diagnostics.Append(resp.Identity.Set(ctx, entityIdentity(org, slug))...)
}

// Delete revokes everyone's connection through it; one an MCP server still uses answers 409.
func (r *connectionProviderResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state connectionProviderModel
	if resp.Diagnostics.Append(req.State.Get(ctx, &state)...); resp.Diagnostics.HasError() {
		return
	}
	org, slug := state.Organization.ValueString(), state.Slug.ValueString()
	err := r.data.client.Do(ctx, http.MethodDelete, r.path(org, slug), url.Values{"confirm": {slug}}, nil, nil)
	if client.IsNotFound(err) {
		err = goneOrError(ctx, r.data.client, org, "connection-providers", err)
	}
	if err != nil {
		addError(&resp.Diagnostics, "Could not delete the connection provider", err)
	}
}

func (r *connectionProviderResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	importEntity(ctx, req, resp)
}
