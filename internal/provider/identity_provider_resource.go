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
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"

	"github.com/getauthproxy/terraform-provider-authproxy/internal/client"
)

// authproxy_identity_provider: an organization's generic OIDC identity provider, the registry's identity_providers_create
// / _get / _update / _delete (x-resources `identity_provider`, key `idp`). The client secret is a write-only argument
// (ADR-067 §7): sent on create and when `client_secret_wo_version` changes, never stored in state, never read back.
// Outbound token exchange (ADR-033) is the optional `token_exchange` block. Without it in the configuration the resource
// never sends `tokenExchange` (the API keeps an omitted block) and ignores the server's: it never resets token exchange
// it doesn't manage. With it, the whole block is sent on every create and update (a sent block replaces the stored one).

const defaultOIDCScopes = "openid email profile"

type identityProviderResource struct{ data *providerData }

func newIdentityProviderResource() resource.Resource { return &identityProviderResource{} }

var (
	_ resource.ResourceWithConfigure   = (*identityProviderResource)(nil)
	_ resource.ResourceWithImportState = (*identityProviderResource)(nil)
	_ resource.ResourceWithIdentity    = (*identityProviderResource)(nil)
	_ resource.ResourceWithModifyPlan  = (*identityProviderResource)(nil)
)

type identityProviderModel struct {
	ID                       types.String `tfsdk:"id"`
	Organization             types.String `tfsdk:"organization"`
	Slug                     types.String `tfsdk:"slug"`
	Name                     types.String `tfsdk:"name"`
	Description              types.String `tfsdk:"description"`
	Issuer                   types.String `tfsdk:"issuer"`
	ClientID                 types.String `tfsdk:"client_id"`
	ClientSecretWO           types.String `tfsdk:"client_secret_wo"`
	ClientSecretWOVersion    types.Int64  `tfsdk:"client_secret_wo_version"`
	Scopes                   types.String `tfsdk:"scopes"`
	DisplayName              types.String `tfsdk:"display_name"`
	EmailClaim               types.String `tfsdk:"email_claim"`
	NameClaim                types.String `tfsdk:"name_claim"`
	SubClaim                 types.String `tfsdk:"sub_claim"`
	GroupsClaim              types.List   `tfsdk:"groups_claim"`
	UseUserinfo              types.Bool   `tfsdk:"use_userinfo"`
	AssumeEmailVerified      types.Bool   `tfsdk:"assume_email_verified"`
	Redirect                 types.String `tfsdk:"redirect"`
	BackchannelLogout        types.Bool   `tfsdk:"backchannel_logout"`
	RPLogout                 types.Bool   `tfsdk:"rp_logout"`
	IDJag                    types.Bool   `tfsdk:"id_jag"`
	IDJagIssuer              types.String `tfsdk:"id_jag_issuer"`
	IDJagAssumeEmailVerified types.Bool   `tfsdk:"id_jag_assume_email_verified"`
	IdentityProviderID       types.String `tfsdk:"identity_provider_id"`
	RedirectURI              types.String `tfsdk:"redirect_uri"`
	BackchannelLogoutURI     types.String `tfsdk:"backchannel_logout_uri"`
	PostLogoutRedirectURI    types.String `tfsdk:"post_logout_redirect_uri"`
	TokenExchange            types.Object `tfsdk:"token_exchange"`
}

// tokenExchangeModel is the `token_exchange` block (ADR-033 §3: keep users' IdP tokens, endpoint and client overrides).
type tokenExchangeModel struct {
	RetainUserTokens              types.Bool   `tfsdk:"retain_user_tokens"`
	TokenEndpoint                 types.String `tfsdk:"token_endpoint"`
	ClientID                      types.String `tfsdk:"client_id"`
	ClientAuth                    types.String `tfsdk:"client_auth"`
	ExchangeClientSecretWO        types.String `tfsdk:"exchange_client_secret_wo"`
	ExchangeClientSecretWOVersion types.Int64  `tfsdk:"exchange_client_secret_wo_version"`
}

var tokenExchangeAttrTypes = map[string]attr.Type{
	"retain_user_tokens": types.BoolType, "token_endpoint": types.StringType, "client_id": types.StringType,
	"client_auth": types.StringType, "exchange_client_secret_wo": types.StringType, "exchange_client_secret_wo_version": types.Int64Type,
}

type tokenExchangeView struct {
	RetainUserTokens bool    `json:"retainUserTokens"`
	TokenEndpoint    *string `json:"tokenEndpoint"`
	ClientID         *string `json:"clientId"`
	ClientAuth       *string `json:"clientAuth"`
}

type identityProviderView struct {
	ID          string  `json:"id"`
	Slug        string  `json:"slug"`
	UpdatedAt   *string `json:"updatedAt"`
	Name        string  `json:"name"`
	Description *string `json:"description"`
	OIDC        *struct {
		Issuer                   string   `json:"issuer"`
		ClientID                 string   `json:"clientId"`
		Scopes                   string   `json:"scopes"`
		DisplayName              string   `json:"displayName"`
		EmailClaim               string   `json:"emailClaim"`
		NameClaim                string   `json:"nameClaim"`
		SubClaim                 string   `json:"subClaim"`
		AssumeEmailVerified      bool     `json:"assumeEmailVerified"`
		GroupsClaim              []string `json:"groupsClaim"`
		UseUserinfo              bool     `json:"useUserinfo"`
		Redirect                 string   `json:"redirect"`
		BackchannelLogout        bool     `json:"backchannelLogout"`
		RPLogout                 bool     `json:"rpLogout"`
		IDJag                    bool     `json:"idJag"`
		IDJagIssuer              *string  `json:"idJagIssuer"`
		IDJagAssumeEmailVerified bool     `json:"idJagAssumeEmailVerified"`
	} `json:"oidc"`
	RedirectURI           *string            `json:"redirectUri"`
	BackchannelLogoutURI  *string            `json:"backchannelLogoutUri"`
	PostLogoutRedirectURI *string            `json:"postLogoutRedirectUri"`
	TokenExchange         *tokenExchangeView `json:"tokenExchange"`
}

type identityProviderEnvelope struct {
	IdentityProvider identityProviderView `json:"identityProvider"`
}

func (r *identityProviderResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_identity_provider"
}

var builtInIdPs = map[string]bool{"google": true, "github": true, "microsoft": true}

func (r *identityProviderResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	replace := []planmodifier.String{stringplanmodifier.RequiresReplace(), stringplanmodifier.UseStateForUnknown()}
	keep := []planmodifier.String{stringplanmodifier.UseStateForUnknown()}
	claim := []validator.String{claimName()}
	resp.Schema = schema.Schema{
		MarkdownDescription: "An organization's OpenID Connect identity provider (Okta, Entra ID, Keycloak, Auth0, …), attached to " +
			"sites with `authproxy_site_identity_provider`. The built-ins (`google`, `github`, `microsoft`) are not resources. " +
			"The client secret is write-only: it never goes to state.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{Computed: true, PlanModifiers: keep,
				MarkdownDescription: "`<organization>/<slug>`, also the import id."},
			"organization": schema.StringAttribute{Optional: true, Computed: true, PlanModifiers: replace,
				Validators:          []validator.String{slugValue()},
				MarkdownDescription: "The organization's slug; the provider's `organization` when not set. Changing it replaces the provider, which changes the URIs to register at the IdP."},
			"slug": schema.StringAttribute{Optional: true, Computed: true, PlanModifiers: replace,
				Validators:          []validator.String{slugValue(), notBuiltInIdP()},
				MarkdownDescription: "Its slug in the organization; made from `name` when not set. `google`, `github` and `microsoft` are reserved. Changing it replaces the provider, which changes the URIs to register at the IdP."},
			"name": schema.StringAttribute{Required: true, Validators: []validator.String{trimmedText(1, 100)},
				MarkdownDescription: "Name in the dashboard."},
			"description": schema.StringAttribute{Optional: true, Computed: true, Default: stringdefault.StaticString(""),
				Validators: []validator.String{trimmedText(0, 500)}, MarkdownDescription: "Free text; empty when not set."},
			"issuer": schema.StringAttribute{Required: true, Validators: []validator.String{oidcIssuer()},
				MarkdownDescription: "The OIDC issuer (`https://`, no trailing slash). Changing it sends `client_secret_wo` again (AuthProxy requires the secret with a new issuer), drops every stored IdP grant and sends users through sign-in again."},
			"client_id": schema.StringAttribute{Required: true, Validators: []validator.String{trimmedText(1, 512)},
				MarkdownDescription: "The OAuth client id registered at the IdP."},
			"client_secret_wo": schema.StringAttribute{Required: true, WriteOnly: true, Sensitive: true,
				Validators:          []validator.String{secretText(2048)},
				MarkdownDescription: "The client secret. **Write-only** (Terraform 1.11+): never stored in state. Sent when the provider is created, when `client_secret_wo_version` changes, and when `issuer` changes."},
			"client_secret_wo_version": schema.Int64Attribute{Optional: true,
				MarkdownDescription: "Change it to send `client_secret_wo` again (a rotation)."},
			"scopes": schema.StringAttribute{Optional: true, Computed: true, Default: stringdefault.StaticString(defaultOIDCScopes),
				Validators:          []validator.String{oidcScopes()},
				MarkdownDescription: "Scopes requested, separated by single spaces; must include `openid`. `openid email profile` when not set."},
			"display_name": schema.StringAttribute{Optional: true, Computed: true, PlanModifiers: keep,
				Validators:          []validator.String{trimmedText(1, 60)},
				MarkdownDescription: "The sign-in button's label (60 characters at most); the provider's `name` when created without one. Sent only when set here; removing it from the configuration keeps the current label."},
			"email_claim": schema.StringAttribute{Optional: true, Computed: true, Default: stringdefault.StaticString("email"), Validators: claim,
				MarkdownDescription: "Claim holding the email (`email`)."},
			"name_claim": schema.StringAttribute{Optional: true, Computed: true, Default: stringdefault.StaticString("name"), Validators: claim,
				MarkdownDescription: "Claim holding the display name (`name`)."},
			"sub_claim": schema.StringAttribute{Optional: true, Computed: true, Default: stringdefault.StaticString("sub"), Validators: claim,
				MarkdownDescription: "Claim holding the stable user id (`sub`)."},
			"groups_claim": schema.ListAttribute{ElementType: types.StringType, Optional: true, Computed: true,
				Validators:          []validator.List{eachString{rule: claimSegment(), min: 1, max: 4}},
				Default:             listdefault.StaticValue(types.ListValueMust(types.StringType, []attr.Value{types.StringValue("groups")})),
				MarkdownDescription: "Path of the claim listing the user's groups, for group rules (`[\"groups\"]`)."},
			"use_userinfo": schema.BoolAttribute{Optional: true, Computed: true, Default: booldefault.StaticBool(false),
				MarkdownDescription: "Also read the userinfo endpoint for group and claim rules."},
			"assume_email_verified": schema.BoolAttribute{Optional: true, Computed: true, Default: booldefault.StaticBool(false),
				MarkdownDescription: "Trust emails without `email_verified`. Only for an IdP whose accounts the organization controls."},
			"redirect": schema.StringAttribute{Optional: true, Computed: true, PlanModifiers: keep,
				Validators:          []validator.String{oneOf("per_idp", "shared")},
				MarkdownDescription: "Which redirect URI the IdP uses: `per_idp` (its own, the default since 2026-12-15) or `shared`. Register the new URI at the IdP before switching. Removing it from the configuration keeps the current one."},
			"backchannel_logout": schema.BoolAttribute{Optional: true, Computed: true, Default: booldefault.StaticBool(false),
				MarkdownDescription: "End AuthProxy sessions when people sign out at the IdP (register `backchannel_logout_uri` there)."},
			"rp_logout": schema.BoolAttribute{Optional: true, Computed: true, Default: booldefault.StaticBool(false),
				MarkdownDescription: "Signing out of a site also signs out of the IdP (register `post_logout_redirect_uri` there)."},
			"id_jag": schema.BoolAttribute{Optional: true, Computed: true, Default: booldefault.StaticBool(false),
				MarkdownDescription: "Accept Enterprise-Managed Authorization (ID-JAG) grants from this IdP. Owners and admins only."},
			"id_jag_issuer": schema.StringAttribute{Optional: true, Validators: []validator.String{httpsOrigin()},
				MarkdownDescription: "The ID-JAG issuer when it isn't the sign-in issuer (an origin on the same host). Owners and admins only."},
			"id_jag_assume_email_verified": schema.BoolAttribute{Optional: true, Computed: true, Default: booldefault.StaticBool(false),
				MarkdownDescription: "Trust an ID-JAG's email without `email_verified`. Owners and admins only."},
			"identity_provider_id": schema.StringAttribute{Computed: true, PlanModifiers: keep, MarkdownDescription: "AuthProxy's internal id."},
			"redirect_uri": schema.StringAttribute{Computed: true, PlanModifiers: keep,
				MarkdownDescription: "The redirect URI to register at the IdP."},
			"backchannel_logout_uri": schema.StringAttribute{Computed: true, PlanModifiers: keep,
				MarkdownDescription: "The back-channel logout URI to register at the IdP."},
			"post_logout_redirect_uri": schema.StringAttribute{Computed: true, PlanModifiers: keep,
				MarkdownDescription: "The post-logout redirect URI to register at the IdP."},
			"token_exchange": schema.SingleNestedAttribute{Optional: true,
				MarkdownDescription: "Outbound token exchange with this IdP (on-behalf-of tokens for backends and MCP servers). " +
					"**Absent: not managed** — whatever AuthProxy has stays as it is, and removing the block later stops managing it " +
					"without resetting anything. Present: the whole block is applied on every change (an attribute left out goes back to its default).",
				Attributes: map[string]schema.Attribute{
					"retain_user_tokens": schema.BoolAttribute{Optional: true, Computed: true, Default: booldefault.StaticBool(false),
						MarkdownDescription: "Keep users' IdP tokens so backends and MCP servers can exchange them (`idp_token` subjects). " +
							"Turning it off deletes the stored tokens, and is refused while something exchanges them."},
					"token_endpoint": schema.StringAttribute{Optional: true, Validators: []validator.String{httpsURL()},
						MarkdownDescription: "The token endpoint for exchanges, when it isn't the discovered one. On the issuer's origin."},
					"client_id": schema.StringAttribute{Optional: true, Validators: []validator.String{trimmedText(1, 512)},
						MarkdownDescription: "A separate OAuth client for exchanges (the sign-in client when not set). Needs `exchange_client_secret_wo`."},
					"client_auth": schema.StringAttribute{Optional: true, Validators: []validator.String{oneOf("client_secret_basic", "client_secret_post")},
						MarkdownDescription: "How the client authenticates at the token endpoint: `client_secret_basic` or `client_secret_post`."},
					"exchange_client_secret_wo": schema.StringAttribute{Optional: true, WriteOnly: true, Sensitive: true,
						Validators: []validator.String{secretText(2048)},
						MarkdownDescription: "The separate client's secret. **Write-only**: never stored in state. Sent when the block is first " +
							"applied, when `exchange_client_secret_wo_version` or `client_id` changes, and when `issuer` changes."},
					"exchange_client_secret_wo_version": schema.Int64Attribute{Optional: true,
						MarkdownDescription: "Change it to send `exchange_client_secret_wo` again (a rotation)."},
				}},
		},
	}
}

func (r *identityProviderResource) IdentitySchema(_ context.Context, _ resource.IdentitySchemaRequest, resp *resource.IdentitySchemaResponse) {
	resp.IdentitySchema = entityIdentitySchema()
}

func (r *identityProviderResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if data := configureData(req, resp); data != nil {
		r.data = data
	}
}

func (r *identityProviderResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	planOrganization(ctx, r.data, req, resp, "identity_provider_id", "redirect_uri", "backchannel_logout_uri", "post_logout_redirect_uri")
	if req.Plan.Raw.IsNull() {
		return
	}
	r.planTokenExchange(ctx, req, resp)
	if req.State.Raw.IsNull() {
		return
	}
	// AuthProxy derives redirect_uri from redirect: a switch changes it.
	var planned, current types.String
	resp.Diagnostics.Append(req.Plan.GetAttribute(ctx, path.Root("redirect"), &planned)...)
	resp.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root("redirect"), &current)...)
	if !planned.IsUnknown() && !planned.IsNull() && planned.ValueString() != current.ValueString() {
		resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("redirect_uri"), types.StringUnknown())...)
	}
	// Another issuer, client or subject claim is another set of people to AuthProxy: it can end every sign-in made with this one.
	for _, name := range []string{"issuer", "client_id", "sub_claim"} {
		var next, now types.String
		resp.Diagnostics.Append(req.Plan.GetAttribute(ctx, path.Root(name), &next)...)
		resp.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root(name), &now)...)
		if next.Equal(now) || (name == "issuer" && !next.IsUnknown() && sameIssuer(next.ValueString(), now.ValueString())) {
			continue
		}
		resp.Diagnostics.AddAttributeWarning(path.Root(name), "People may have to sign in again",
			"A change of "+name+" can end for good the sessions and tokens of everyone who signed in with this provider, on every site it is attached to.")
	}
	// A new issuer sends client_secret_wo with it (AuthProxy refuses a new issuer without the secret), even when its
	// version didn't change: say so, so a secret entered for the old IdP isn't sent to the new one unnoticed.
	var plannedIssuer, currentIssuer types.String
	var plannedVersion, currentVersion types.Int64
	resp.Diagnostics.Append(req.Plan.GetAttribute(ctx, path.Root("issuer"), &plannedIssuer)...)
	resp.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root("issuer"), &currentIssuer)...)
	resp.Diagnostics.Append(req.Plan.GetAttribute(ctx, path.Root("client_secret_wo_version"), &plannedVersion)...)
	resp.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root("client_secret_wo_version"), &currentVersion)...)
	if !plannedIssuer.IsUnknown() && !sameIssuer(plannedIssuer.ValueString(), currentIssuer.ValueString()) && plannedVersion.Equal(currentVersion) {
		resp.Diagnostics.AddAttributeWarning(path.Root("issuer"), "The issuer changes: client_secret_wo is sent with it",
			"AuthProxy needs the client secret again with a new issuer, so this apply sends the configured client_secret_wo to "+
				plannedIssuer.ValueString()+". Make sure it is the secret registered there; bump client_secret_wo_version too to make the rotation explicit.")
	}
}

// planTokenExchange checks the token_exchange block at plan time: the endpoint on the issuer's origin, a separate client
// with its secret when the secret must be sent, no secret without a separate client; and warns when the block is removed.
func (r *identityProviderResource) planTokenExchange(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	var planned, current types.Object
	var issuer types.String
	resp.Diagnostics.Append(req.Plan.GetAttribute(ctx, path.Root("token_exchange"), &planned)...)
	resp.Diagnostics.Append(req.Plan.GetAttribute(ctx, path.Root("issuer"), &issuer)...)
	if !req.State.Raw.IsNull() {
		resp.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root("token_exchange"), &current)...)
	}
	if resp.Diagnostics.HasError() {
		return
	}
	if planned.IsNull() {
		if !current.IsNull() && !current.IsUnknown() {
			resp.Diagnostics.AddAttributeWarning(path.Root("token_exchange"), "Token exchange no longer managed",
				"Without the token_exchange block, Terraform stops managing token exchange: AuthProxy keeps the current settings "+
					"(and any stored user tokens). Change them in the dashboard, or add the block back.")
		}
		return
	}
	if planned.IsUnknown() {
		return
	}
	var te tokenExchangeModel
	resp.Diagnostics.Append(planned.As(ctx, &te, basetypes.ObjectAsOptions{})...)
	if !req.State.Raw.IsNull() && current.IsNull() {
		if changes := takeOverWarnings(serverTokenExchange(ctx, req.Private), &te); len(changes) > 0 {
			resp.Diagnostics.AddAttributeWarning(path.Root("token_exchange"), "This block replaces token exchange set outside Terraform",
				"AuthProxy already has token exchange settings for this provider, which Terraform didn't manage; the plan shows "+
					"only additions, but applying the block replaces them:\n- "+strings.Join(changes, "\n- ")+
					"\nCopy the current values into the block to keep them.")
		}
	}
	var secret types.String
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("token_exchange").AtName("exchange_client_secret_wo"), &secret)...)
	if resp.Diagnostics.HasError() {
		return
	}
	at := path.Root("token_exchange")
	if !te.TokenEndpoint.IsNull() && !te.TokenEndpoint.IsUnknown() && !issuer.IsUnknown() && originOf(te.TokenEndpoint.ValueString()) != originOf(issuer.ValueString()) {
		resp.Diagnostics.AddAttributeError(at.AtName("token_endpoint"), "Invalid value",
			"must be on the issuer's origin ("+originOf(issuer.ValueString())+"): AuthProxy sends the exchange client's credentials there")
	}
	clientSet := !te.ClientID.IsNull()
	if !clientSet && !secret.IsNull() {
		resp.Diagnostics.AddAttributeError(at.AtName("exchange_client_secret_wo"), "Invalid value",
			"is the secret of a separate exchange client: set client_id, or remove it (the sign-in client's secret is client_secret_wo)")
	}
	if clientSet && secret.IsNull() && exchangeSecretDue(ctx, &te, current, issuer, req.State) {
		resp.Diagnostics.AddAttributeError(at.AtName("exchange_client_secret_wo"), "Missing value",
			"a separate exchange client needs its secret when the block is first applied, and when client_id or issuer changes")
	}
}

// exchangeSecretDue: whether exchange_client_secret_wo goes out with this change: the block is new (created, imported or
// newly managed), its version or client changed, or the issuer moved (AuthProxy refuses a moved issuer without it).
// Only with a separate client: without one, exchanges use the sign-in client and its secret.
func exchangeSecretDue(ctx context.Context, te *tokenExchangeModel, current types.Object, issuer types.String, state tfsdkGetter) bool {
	if te.ClientID.IsNull() {
		return false
	}
	if current.IsNull() || current.IsUnknown() {
		return true
	}
	var before tokenExchangeModel
	if diags := current.As(ctx, &before, basetypes.ObjectAsOptions{}); diags.HasError() {
		return true
	}
	if !te.ExchangeClientSecretWOVersion.Equal(before.ExchangeClientSecretWOVersion) || !te.ClientID.Equal(before.ClientID) {
		return true
	}
	var stateIssuer types.String
	if state != nil {
		state.GetAttribute(ctx, path.Root("issuer"), &stateIssuer)
	}
	return !issuer.IsUnknown() && !sameIssuer(issuer.ValueString(), stateIssuer.ValueString())
}

// originOf: scheme://host[:port] of an absolute URL, lower-cased with the default port dropped, as a URL origin; "" when
// it isn't one.
func originOf(raw string) string {
	u, err := url.Parse(jsTrim(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	host := strings.ToLower(u.Host)
	switch strings.ToLower(u.Scheme) {
	case "https":
		host = strings.TrimSuffix(host, ":443")
	case "http":
		host = strings.TrimSuffix(host, ":80")
	}
	return strings.ToLower(u.Scheme) + "://" + host
}

// tokenExchangeBody: the `tokenExchange` input from the planned block, the whole block (a sent block replaces the
// stored one: `”` clears an override, an omitted clientAuth is dropped). The secret only when given.
func tokenExchangeBody(ctx context.Context, block types.Object, secret string) (map[string]any, diag.Diagnostics) {
	var te tokenExchangeModel
	diags := block.As(ctx, &te, basetypes.ObjectAsOptions{})
	b := map[string]any{
		"retainUserTokens": te.RetainUserTokens.ValueBool(),
		"tokenEndpoint":    te.TokenEndpoint.ValueString(),
		"clientId":         te.ClientID.ValueString(),
	}
	if !te.ClientAuth.IsNull() {
		b["clientAuth"] = te.ClientAuth.ValueString()
	}
	if secret != "" {
		b["exchangeClientSecret"] = secret
	}
	return b, diags
}

// tokenExchangeFromView: the block as AuthProxy has it, with the version kept from before and the secret null.
func tokenExchangeFromView(v *tokenExchangeView, version types.Int64) types.Object {
	if v == nil {
		v = &tokenExchangeView{}
	}
	return types.ObjectValueMust(tokenExchangeAttrTypes, map[string]attr.Value{
		"retain_user_tokens": types.BoolValue(v.RetainUserTokens), "token_endpoint": optString(v.TokenEndpoint),
		"client_id": optString(v.ClientID), "client_auth": optString(v.ClientAuth), "exchange_client_secret_wo": types.StringNull(),
		"exchange_client_secret_wo_version": version,
	})
}

// Private state: the server's token exchange (always, so a plan that takes it over can say what it would change),
// and "imported" until the first read after an import (which then fills the block from the server).
const (
	privServerTokenExchange = "server_token_exchange"
	privImported            = "imported"
)

type privateSetter interface {
	SetKey(ctx context.Context, key string, value []byte) diag.Diagnostics
}

type privateGetter interface {
	GetKey(ctx context.Context, key string) ([]byte, diag.Diagnostics)
}

func storeServerTokenExchange(ctx context.Context, p privateSetter, v *tokenExchangeView) diag.Diagnostics {
	raw, _ := json.Marshal(v) // "null" when not configured
	return p.SetKey(ctx, privServerTokenExchange, raw)
}

func serverTokenExchange(ctx context.Context, p privateGetter) *tokenExchangeView {
	if p == nil {
		return nil
	}
	raw, diags := p.GetKey(ctx, privServerTokenExchange)
	if diags.HasError() || len(raw) == 0 {
		return nil
	}
	var v *tokenExchangeView
	if json.Unmarshal(raw, &v) != nil {
		return nil
	}
	return v
}

// takeOverWarnings: what applying the block would change in token exchange AuthProxy already has but Terraform didn't
// manage (the plan shows only additions, since state has no block).
func takeOverWarnings(server *tokenExchangeView, te *tokenExchangeModel) []string {
	if server == nil {
		return nil
	}
	str := func(p *string) string {
		if p == nil {
			return ""
		}
		return *p
	}
	var out []string
	if server.RetainUserTokens && !te.RetainUserTokens.IsUnknown() && !te.RetainUserTokens.ValueBool() {
		out = append(out, "retain_user_tokens true -> false: AuthProxy deletes every stored user IdP token (or refuses, while "+
			"backends or MCP servers exchange them)")
	}
	if !server.RetainUserTokens && te.RetainUserTokens.ValueBool() {
		out = append(out, "retain_user_tokens false -> true")
	}
	if !te.TokenEndpoint.IsUnknown() && str(server.TokenEndpoint) != te.TokenEndpoint.ValueString() {
		if te.TokenEndpoint.IsNull() {
			out = append(out, fmt.Sprintf("token_endpoint %q is cleared (exchanges go to the discovered endpoint)", str(server.TokenEndpoint)))
		} else {
			out = append(out, fmt.Sprintf("token_endpoint %q -> %q", str(server.TokenEndpoint), te.TokenEndpoint.ValueString()))
		}
	}
	if !te.ClientID.IsUnknown() && str(server.ClientID) != te.ClientID.ValueString() {
		if te.ClientID.IsNull() {
			out = append(out, fmt.Sprintf("the separate exchange client %q and its stored secret are dropped (exchanges use the sign-in client)", str(server.ClientID)))
		} else {
			out = append(out, fmt.Sprintf("client_id %q -> %q", str(server.ClientID), te.ClientID.ValueString()))
		}
	}
	if !te.ClientAuth.IsUnknown() && str(server.ClientAuth) != te.ClientAuth.ValueString() {
		out = append(out, fmt.Sprintf("client_auth %q -> %q", str(server.ClientAuth), te.ClientAuth.ValueString()))
	}
	return out
}

// exchangeVersion: the block's secret version (null when the block is).
func exchangeVersion(ctx context.Context, block types.Object) types.Int64 {
	if block.IsNull() || block.IsUnknown() {
		return types.Int64Null()
	}
	var te tokenExchangeModel
	block.As(ctx, &te, basetypes.ObjectAsOptions{})
	return te.ExchangeClientSecretWOVersion
}

// sameIssuer compares issuers as AuthProxy does (trailing slashes ignored).
func sameIssuer(a, b string) bool {
	return strings.TrimRight(jsTrim(a), "/") == strings.TrimRight(jsTrim(b), "/")
}

func (m *identityProviderModel) groups() []string {
	var out []string
	for _, v := range m.GroupsClaim.Elements() {
		if s, ok := v.(types.String); ok {
			out = append(out, s.ValueString())
		}
	}
	return out
}

// createBody is identity_providers_create's input (the fields it takes).
func (m *identityProviderModel) createBody(secret string) map[string]any {
	b := map[string]any{
		"name":                m.Name.ValueString(),
		"issuer":              m.Issuer.ValueString(),
		"clientId":            m.ClientID.ValueString(),
		"clientSecret":        secret,
		"scopes":              m.Scopes.ValueString(),
		"emailClaim":          m.EmailClaim.ValueString(),
		"nameClaim":           m.NameClaim.ValueString(),
		"subClaim":            m.SubClaim.ValueString(),
		"groupsClaim":         m.groups(),
		"useUserinfo":         m.UseUserinfo.ValueBool(),
		"assumeEmailVerified": m.AssumeEmailVerified.ValueBool(),
	}
	if s := m.Slug.ValueString(); !m.Slug.IsUnknown() && s != "" {
		b["slug"] = s
	}
	if d := m.Description.ValueString(); d != "" {
		b["description"] = d
	}
	if !m.DisplayName.IsUnknown() && !m.DisplayName.IsNull() {
		b["displayName"] = m.DisplayName.ValueString()
	}
	return b
}

// needsUpdateAfterCreate: settings the create doesn't take, set to something other than what a new provider has.
func (m *identityProviderModel) needsUpdateAfterCreate() bool {
	return m.BackchannelLogout.ValueBool() || m.RPLogout.ValueBool() || m.IDJag.ValueBool() || m.IDJagAssumeEmailVerified.ValueBool() ||
		(!m.IDJagIssuer.IsNull() && m.IDJagIssuer.ValueString() != "") ||
		(!m.Redirect.IsNull() && !m.Redirect.IsUnknown() && m.Redirect.ValueString() != "per_idp")
}

// updateBody is identity_providers_update's input: every managed field, so a field removed from the configuration goes
// back to its default (the API keeps an omitted field). The secret only when given (a rotation); the ID-JAG fields are
// refused only when they change, so sending them unchanged is fine for members. `displayName` only when the
// configuration sets it: the create copies `name` (100 characters at most) into it, while the update takes 60 at most,
// so sending back a long copied label would refuse every update of that provider.
func (m *identityProviderModel) updateBody(secret string, displayNameInConfig bool) map[string]any {
	b := map[string]any{
		"name":                     m.Name.ValueString(),
		"description":              m.Description.ValueString(),
		"issuer":                   m.Issuer.ValueString(),
		"clientId":                 m.ClientID.ValueString(),
		"scopes":                   m.Scopes.ValueString(),
		"emailClaim":               m.EmailClaim.ValueString(),
		"nameClaim":                m.NameClaim.ValueString(),
		"subClaim":                 m.SubClaim.ValueString(),
		"groupsClaim":              m.groups(),
		"useUserinfo":              m.UseUserinfo.ValueBool(),
		"assumeEmailVerified":      m.AssumeEmailVerified.ValueBool(),
		"backchannelLogout":        m.BackchannelLogout.ValueBool(),
		"rpLogout":                 m.RPLogout.ValueBool(),
		"idJag":                    m.IDJag.ValueBool(),
		"idJagAssumeEmailVerified": m.IDJagAssumeEmailVerified.ValueBool(),
	}
	if m.IDJagIssuer.IsNull() || m.IDJagIssuer.ValueString() == "" {
		b["idJagIssuer"] = nil
	} else {
		b["idJagIssuer"] = m.IDJagIssuer.ValueString()
	}
	if displayNameInConfig && !m.DisplayName.IsUnknown() && !m.DisplayName.IsNull() {
		b["displayName"] = m.DisplayName.ValueString()
	}
	if !m.Redirect.IsUnknown() && !m.Redirect.IsNull() {
		b["redirect"] = m.Redirect.ValueString()
	}
	if secret != "" {
		b["clientSecret"] = secret
	}
	return b
}

func optString(p *string) types.String {
	if p == nil {
		return types.StringNull()
	}
	return types.StringValue(*p)
}

// fromView copies the API's view into the model. The write-only secret and its version are left as they are; the
// token_exchange block is read only when it is managed (not null in the model).
func (m *identityProviderModel) fromView(ctx context.Context, org string, v identityProviderView) {
	if !m.TokenExchange.IsNull() {
		m.TokenExchange = tokenExchangeFromView(v.TokenExchange, exchangeVersion(ctx, m.TokenExchange))
	}
	m.Organization = types.StringValue(org)
	m.Slug = types.StringValue(v.Slug)
	m.ID = types.StringValue(org + "/" + v.Slug)
	m.IdentityProviderID = types.StringValue(v.ID)
	m.Name = types.StringValue(v.Name)
	m.Description = types.StringValue("")
	if v.Description != nil {
		m.Description = types.StringValue(*v.Description)
	}
	m.RedirectURI = optString(v.RedirectURI)
	m.BackchannelLogoutURI = optString(v.BackchannelLogoutURI)
	m.PostLogoutRedirectURI = optString(v.PostLogoutRedirectURI)
	m.ClientSecretWO = types.StringNull()
	o := v.OIDC
	if o == nil {
		return
	}
	m.Issuer = types.StringValue(o.Issuer)
	m.ClientID = types.StringValue(o.ClientID)
	m.Scopes = types.StringValue(o.Scopes)
	m.DisplayName = types.StringValue(o.DisplayName)
	m.EmailClaim = types.StringValue(o.EmailClaim)
	m.NameClaim = types.StringValue(o.NameClaim)
	m.SubClaim = types.StringValue(o.SubClaim)
	groups := make([]attr.Value, 0, len(o.GroupsClaim))
	for _, g := range o.GroupsClaim {
		groups = append(groups, types.StringValue(g))
	}
	m.GroupsClaim = types.ListValueMust(types.StringType, groups)
	m.UseUserinfo = types.BoolValue(o.UseUserinfo)
	m.AssumeEmailVerified = types.BoolValue(o.AssumeEmailVerified)
	m.Redirect = types.StringValue(o.Redirect)
	m.BackchannelLogout = types.BoolValue(o.BackchannelLogout)
	m.RPLogout = types.BoolValue(o.RPLogout)
	m.IDJag = types.BoolValue(o.IDJag)
	m.IDJagIssuer = optString(o.IDJagIssuer)
	m.IDJagAssumeEmailVerified = types.BoolValue(o.IDJagAssumeEmailVerified)
}

func (r *identityProviderResource) path(org string, slug ...string) string {
	return client.Path(append([]string{"api", org, "identity-providers"}, slug...)...)
}

// configured: whether the configuration sets attribute `name` (not null; unknown counts as set).
func configured(ctx context.Context, config tfsdkGetter, name string, diags *diag.Diagnostics) bool {
	var v attr.Value
	diags.Append(config.GetAttribute(ctx, path.Root(name), &v)...)
	return v != nil && !v.IsNull()
}

type tfsdkGetter interface {
	GetAttribute(context.Context, path.Path, any) diag.Diagnostics
}

func (r *identityProviderResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan identityProviderModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	var secret types.String
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("client_secret_wo"), &secret)...)
	displayNameInConfig := configured(ctx, req.Config, "display_name", &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	org := plan.Organization.ValueString()
	body := plan.createBody(secret.ValueString())
	if !plan.TokenExchange.IsNull() {
		var exSecret types.String
		resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("token_exchange").AtName("exchange_client_secret_wo"), &exSecret)...)
		te, diags := tokenExchangeBody(ctx, plan.TokenExchange, exSecret.ValueString())
		resp.Diagnostics.Append(diags...)
		body["tokenExchange"] = te
	}
	if resp.Diagnostics.HasError() {
		return
	}
	var out identityProviderEnvelope
	if err := r.data.client.Do(ctx, http.MethodPost, r.path(org), nil, body, &out); err != nil {
		addError(&resp.Diagnostics, "Could not create the identity provider", err)
		return
	}
	slug := out.IdentityProvider.Slug
	if plan.needsUpdateAfterCreate() {
		if err := r.data.client.Do(ctx, http.MethodPatch, r.path(org, slug), nil, plan.updateBody("", displayNameInConfig), &out); err != nil {
			// Settings the create doesn't take were refused (an ID-JAG field by a member, a refused ID-JAG issuer, …).
			// Kept in state, the provider would be tainted and replaced by every apply, each time with a new id (so a
			// new redirect_uri), and refused again: delete it instead, and leave nothing in state.
			delErr := r.data.client.Do(ctx, http.MethodDelete, r.path(org, slug), url.Values{"confirm": {slug}}, nil, nil)
			if delErr != nil && !client.IsNotFound(delErr) {
				addError(&resp.Diagnostics, "Created the identity provider, but could not apply its other settings; deleting it failed too: "+
					"delete "+org+"/"+slug+" in the dashboard, or import it", err)
				return
			}
			addError(&resp.Diagnostics, "Could not apply the identity provider's settings (it was created, then deleted)", err)
			return
		}
	}
	version := plan.ClientSecretWOVersion
	plan.fromView(ctx, org, out.IdentityProvider)
	plan.ClientSecretWOVersion = version
	resp.Diagnostics.Append(storeServerTokenExchange(ctx, resp.Private, out.IdentityProvider.TokenExchange)...)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
	resp.Diagnostics.Append(keepVersion(ctx, resp.Private, out.IdentityProvider.UpdatedAt)...)
	resp.Diagnostics.Append(resp.Identity.Set(ctx, entityIdentity(org, slug))...)
}

func (r *identityProviderResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state identityProviderModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	org, slug := state.Organization.ValueString(), state.Slug.ValueString()
	var out identityProviderEnvelope
	err := r.data.client.Do(ctx, http.MethodGet, r.path(org, slug), nil, nil, &out)
	if client.IsNotFound(err) {
		if orgErr := goneOrError(ctx, r.data.client, org, "identity-providers", err); orgErr != nil {
			addError(&resp.Diagnostics, "Could not read the identity provider", orgErr)
			return
		}
		removeGone(ctx, resp, map[string]string{"organization": org, "slug": slug})
		return
	}
	if err != nil {
		addError(&resp.Diagnostics, "Could not read the identity provider", err)
		return
	}
	// The first read after an import takes token exchange from AuthProxy, so a configuration with the block plans a
	// real diff against it (and one without plans its removal), instead of a silent overwrite.
	if imported, diags := req.Private.GetKey(ctx, privImported); !diags.HasError() && string(imported) == "true" {
		if state.TokenExchange.IsNull() && out.IdentityProvider.TokenExchange != nil {
			state.TokenExchange = tokenExchangeFromView(out.IdentityProvider.TokenExchange, types.Int64Null())
		}
		resp.Diagnostics.Append(resp.Private.SetKey(ctx, privImported, nil)...)
	}
	version := state.ClientSecretWOVersion
	state.fromView(ctx, org, out.IdentityProvider)
	state.ClientSecretWOVersion = version
	resp.Diagnostics.Append(storeServerTokenExchange(ctx, resp.Private, out.IdentityProvider.TokenExchange)...)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
	resp.Diagnostics.Append(keepVersion(ctx, resp.Private, out.IdentityProvider.UpdatedAt)...)
	resp.Diagnostics.Append(resp.Identity.Set(ctx, entityIdentity(org, slug))...)
}

func (r *identityProviderResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state identityProviderModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	// The secret goes out when its version changed (a rotation: Terraform can't compare a write-only value), and when the
	// issuer changes: AuthProxy refuses a new issuer without the secret, so it is never sent where it wasn't entered for.
	secret := ""
	if !plan.ClientSecretWOVersion.Equal(state.ClientSecretWOVersion) || !sameIssuer(plan.Issuer.ValueString(), state.Issuer.ValueString()) {
		var s types.String
		resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("client_secret_wo"), &s)...)
		secret = s.ValueString()
	}
	displayNameInConfig := configured(ctx, req.Config, "display_name", &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	org, slug := plan.Organization.ValueString(), plan.Slug.ValueString()
	body := plan.updateBody(secret, displayNameInConfig)
	if !plan.TokenExchange.IsNull() {
		exSecret := ""
		var te tokenExchangeModel
		resp.Diagnostics.Append(plan.TokenExchange.As(ctx, &te, basetypes.ObjectAsOptions{})...)
		if exchangeSecretDue(ctx, &te, state.TokenExchange, plan.Issuer, req.State) {
			var s types.String
			resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("token_exchange").AtName("exchange_client_secret_wo"), &s)...)
			exSecret = s.ValueString()
		}
		block, diags := tokenExchangeBody(ctx, plan.TokenExchange, exSecret)
		resp.Diagnostics.Append(diags...)
		body["tokenExchange"] = block
	}
	if resp.Diagnostics.HasError() {
		return
	}
	var out identityProviderEnvelope
	if err := expectVersion(ctx, req.Private, body); err != nil {
		addError(&resp.Diagnostics, "Could not update the identity provider", err)
		return
	}
	if err := r.data.client.Do(ctx, http.MethodPatch, r.path(org, slug), nil, body, &out); err != nil {
		addError(&resp.Diagnostics, "Could not update the identity provider", err)
		return
	}
	version := plan.ClientSecretWOVersion
	plan.fromView(ctx, org, out.IdentityProvider)
	plan.ClientSecretWOVersion = version
	resp.Diagnostics.Append(storeServerTokenExchange(ctx, resp.Private, out.IdentityProvider.TokenExchange)...)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
	resp.Diagnostics.Append(keepVersion(ctx, resp.Private, out.IdentityProvider.UpdatedAt)...)
	resp.Diagnostics.Append(resp.Identity.Set(ctx, entityIdentity(org, slug))...)
}

func (r *identityProviderResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state identityProviderModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	org, slug := state.Organization.ValueString(), state.Slug.ValueString()
	// ADR-059 §4.1: `confirm` names the target again. A provider still attached to a site answers 409 `in_use`.
	err := r.data.client.Do(ctx, http.MethodDelete, r.path(org, slug), url.Values{"confirm": {slug}}, nil, nil)
	if client.IsNotFound(err) {
		err = goneOrError(ctx, r.data.client, org, "identity-providers", err)
	}
	if err != nil {
		addError(&resp.Diagnostics, "Could not delete the identity provider", err)
	}
}

func (r *identityProviderResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	importEntity(ctx, req, resp)
	if resp.Diagnostics.HasError() {
		return
	}
	var slug types.String
	resp.Diagnostics.Append(resp.State.GetAttribute(ctx, path.Root("slug"), &slug)...)
	if builtInIdPs[slug.ValueString()] {
		resp.Diagnostics.AddError("Built-in provider", "google, github and microsoft are built in: attach them to sites, there is nothing to import.")
		return
	}
	resp.Diagnostics.Append(resp.Private.SetKey(ctx, privImported, []byte("true"))...)
}
