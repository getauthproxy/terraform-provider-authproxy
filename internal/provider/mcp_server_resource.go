package provider

import (
	"context"
	"net/http"
	"net/url"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/boolplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"

	"github.com/getauthproxy/terraform-provider-authproxy/internal/client"
)

// authproxy_mcp_server: an organization's MCP server or REST API (OpenAPI) for federated sites, the registry's
// mcp_servers_create / _get / _update / _delete (x-resources `mcp_server`, key `server`; ADR-029, ADR-030, ADR-032).
// The upstream credential is the write-only `token_wo` (ADR-067 §7). Outbound auth by token exchange (ADR-033) and by
// each user's connection (ADR-049) are nested blocks; an upstream behind AuthProxy Tunnel (ADR-055) is the `tunnel`
// block, its connector keys stay runtime (dashboard, CLI). A shared secret AuthProxy generates is never stored in
// state (ADR-067 Q4): give one in `token_wo`, or read the generated one once by rotating it in the dashboard or CLI.

const (
	defaultSecretHeader    = "X-AuthProxy-Secret"
	defaultAssertionHeader = "X-AuthProxy-Assertion"
	defaultConnectionHdr   = "Authorization"
	minSharedSecret        = 32
	maxSpecChars           = 1024 * 1024
)

type mcpServerResource struct{ data *providerData }

func newMCPServerResource() resource.Resource { return &mcpServerResource{} }

var (
	_ resource.ResourceWithConfigure      = (*mcpServerResource)(nil)
	_ resource.ResourceWithImportState    = (*mcpServerResource)(nil)
	_ resource.ResourceWithIdentity       = (*mcpServerResource)(nil)
	_ resource.ResourceWithModifyPlan     = (*mcpServerResource)(nil)
	_ resource.ResourceWithValidateConfig = (*mcpServerResource)(nil)
)

type mcpServerModel struct {
	ID                    types.String `tfsdk:"id"`
	Organization          types.String `tfsdk:"organization"`
	Slug                  types.String `tfsdk:"slug"`
	Name                  types.String `tfsdk:"name"`
	Description           types.String `tfsdk:"description"`
	Kind                  types.String `tfsdk:"kind"`
	URL                   types.String `tfsdk:"url"`
	SpecURL               types.String `tfsdk:"spec_url"`
	SpecDocument          types.String `tfsdk:"spec_document"`
	AuthType              types.String `tfsdk:"auth_type"`
	TokenWO               types.String `tfsdk:"token_wo"`
	TokenWOVersion        types.Int64  `tfsdk:"token_wo_version"`
	APIKeyIn              types.String `tfsdk:"api_key_in"`
	APIKeyName            types.String `tfsdk:"api_key_name"`
	SecretHeaderName      types.String `tfsdk:"secret_header_name"`
	TokenExchange         types.Object `tfsdk:"token_exchange"`
	Connection            types.Object `tfsdk:"user_connection"`
	IdentityHeaders       types.Bool   `tfsdk:"identity_headers"`
	IdentityJWT           types.Bool   `tfsdk:"identity_jwt"`
	IdentityJWTHeaderName types.String `tfsdk:"identity_jwt_header_name"`
	IdentityJWTAudience   types.String `tfsdk:"identity_jwt_audience"`
	IdentityJWTTTLSeconds types.Int64  `tfsdk:"identity_jwt_ttl_seconds"`
	TimeoutMS             types.Int64  `tfsdk:"timeout_ms"`
	ToolFilter            types.Object `tfsdk:"tool_filter"`
	RequiredScope         types.String `tfsdk:"required_scope"`
	Enabled               types.Bool   `tfsdk:"enabled"`
	Tunnel                types.Object `tfsdk:"tunnel"`
	MCPServerID           types.String `tfsdk:"mcp_server_id"`
}

// exchangeTargetModel: the `token_exchange` block, what to ask the identity provider's token endpoint for (ADR-033 §3).
type exchangeTargetModel struct {
	IdentityProvider   types.String `tfsdk:"identity_provider"`
	Subject            types.String `tfsdk:"subject"`
	Profile            types.String `tfsdk:"profile"`
	Audience           types.String `tfsdk:"audience"`
	Resource           types.List   `tfsdk:"resource"`
	Scope              types.String `tfsdk:"scope"`
	RequestedTokenType types.String `tfsdk:"requested_token_type"`
	SubjectTokenType   types.String `tfsdk:"subject_token_type"`
	SubjectAudience    types.String `tfsdk:"subject_audience"`
	HeaderName         types.String `tfsdk:"header_name"`
}

var exchangeTargetAttrTypes = map[string]attr.Type{
	"identity_provider": types.StringType, "subject": types.StringType, "profile": types.StringType, "audience": types.StringType,
	"resource": types.ListType{ElemType: types.StringType}, "scope": types.StringType, "requested_token_type": types.StringType,
	"subject_token_type": types.StringType, "subject_audience": types.StringType, "header_name": types.StringType,
}

type connectionModel struct {
	Provider       types.String `tfsdk:"provider"`
	HeaderName     types.String `tfsdk:"header_name"`
	Scheme         types.String `tfsdk:"scheme"`
	RequiredScopes types.List   `tfsdk:"required_scopes"`
}

var connectionAttrTypes = map[string]attr.Type{
	"provider": types.StringType, "header_name": types.StringType, "scheme": types.StringType,
	"required_scopes": types.ListType{ElemType: types.StringType},
}

type toolFilterModel struct {
	Mode  types.String `tfsdk:"mode"`
	Tools types.List   `tfsdk:"tools"`
}

var toolFilterAttrTypes = map[string]attr.Type{"mode": types.StringType, "tools": types.ListType{ElemType: types.StringType}}

type tunnelModel struct {
	Path         types.String `tfsdk:"path"`
	LocalURLHint types.String `tfsdk:"local_url_hint"`
}

var tunnelAttrTypes = map[string]attr.Type{"path": types.StringType, "local_url_hint": types.StringType}

// The API's view (McpServerView), for the fields the resource manages.
type exchangeTargetView struct {
	IdentityProvider   string   `json:"identityProvider"`
	Subject            string   `json:"subject"`
	Profile            string   `json:"profile"`
	Audience           *string  `json:"audience"`
	Resource           []string `json:"resource"`
	Scope              *string  `json:"scope"`
	RequestedTokenType *string  `json:"requestedTokenType"`
	SubjectTokenType   *string  `json:"subjectTokenType"`
	SubjectAudience    *string  `json:"subjectAudience"`
	HeaderName         *string  `json:"headerName"`
}

type mcpServerView struct {
	ID          string  `json:"id"`
	Slug        string  `json:"slug"`
	Name        string  `json:"name"`
	Description *string `json:"description"`
	Kind        string  `json:"kind"`
	URL         string  `json:"url"`
	Auth        struct {
		Type          string              `json:"type"`
		HeaderName    string              `json:"headerName"`
		In            string              `json:"in"`
		Name          string              `json:"name"`
		TokenExchange *exchangeTargetView `json:"tokenExchange"`
		Connection    *struct {
			Provider       *string  `json:"provider"`
			HeaderName     string   `json:"headerName"`
			Scheme         string   `json:"scheme"`
			RequiredScopes []string `json:"requiredScopes"`
		} `json:"connection"`
	} `json:"auth"`
	Identity struct {
		Headers   bool `json:"headers"`
		SignedJWT *struct {
			HeaderName        string `json:"headerName"`
			Audience          string `json:"audience"`
			AudienceIsDefault bool   `json:"audienceIsDefault"`
			TTLSeconds        int64  `json:"ttlSeconds"`
		} `json:"signedJwt"`
	} `json:"identity"`
	TimeoutMS *int64 `json:"timeoutMs"`
	Tunnel    *struct {
		Active       bool    `json:"active"`
		Path         string  `json:"path"`
		LocalURLHint *string `json:"localUrlHint"`
	} `json:"tunnel"`
	OpenAPI *struct {
		Source    string  `json:"source"`
		SourceURL *string `json:"sourceUrl"`
	} `json:"openapi"`
	ToolFilter *struct {
		Mode  string   `json:"mode"`
		Tools []string `json:"tools"`
	} `json:"toolFilter"`
	RequiredScope *string `json:"requiredScope"`
	Enabled       bool    `json:"enabled"`
}

type mcpServerEnvelope struct {
	MCPServer mcpServerView `json:"mcpServer"`
	// revealedCredential (a generated shared secret) is deliberately not decoded: it never reaches state or logs.
}

func (r *mcpServerResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_mcp_server"
}

func (r *mcpServerResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	replace := []planmodifier.String{stringplanmodifier.RequiresReplace(), stringplanmodifier.UseStateForUnknown()}
	keep := []planmodifier.String{stringplanmodifier.UseStateForUnknown()}
	keepBool := []planmodifier.Bool{boolplanmodifier.UseStateForUnknown()}
	strList := func(desc string, rule stringRule, max int) schema.ListAttribute {
		return schema.ListAttribute{ElementType: types.StringType, Optional: true, Computed: true,
			Default:    listdefault.StaticValue(types.ListValueMust(types.StringType, []attr.Value{})),
			Validators: []validator.List{eachString{rule: rule, min: 0, max: max, unique: true}}, MarkdownDescription: desc}
	}
	resp.Schema = schema.Schema{
		MarkdownDescription: "An organization's upstream MCP server, or a REST API described by an OpenAPI spec whose operations " +
			"become tools, for federated (`mcp`) sites; attach it with `authproxy_site_mcp_server`. A change applies on every " +
			"site it is attached to. The upstream credential (`token_wo`) is write-only: it never goes to state.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{Computed: true, PlanModifiers: keep,
				MarkdownDescription: "`<organization>/<slug>`, also the import id."},
			"organization": schema.StringAttribute{Optional: true, Computed: true, PlanModifiers: replace,
				Validators:          []validator.String{slugValue()},
				MarkdownDescription: "The organization's slug; the provider's `organization` when not set. Changing it replaces the server."},
			"slug": schema.StringAttribute{Optional: true, Computed: true, PlanModifiers: replace,
				Validators:          []validator.String{slugValue()},
				MarkdownDescription: "Its slug in the organization; made from `name` when not set. Changing it replaces the server."},
			"name": schema.StringAttribute{Required: true, Validators: []validator.String{trimmedText(1, 100)},
				MarkdownDescription: "Name in the dashboard."},
			"description": schema.StringAttribute{Optional: true, Computed: true, Default: stringdefault.StaticString(""),
				Validators: []validator.String{trimmedText(0, 500)}, MarkdownDescription: "Free text; empty when not set."},
			"kind": schema.StringAttribute{Optional: true, Computed: true, Default: stringdefault.StaticString("mcp"),
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()}, Validators: []validator.String{oneOf("mcp", "openapi")},
				MarkdownDescription: "`mcp` (an MCP server; `url` is its endpoint) or `openapi` (a REST API; `spec_url` or `spec_document` " +
					"describes it, `url` is its base URL). Changing it replaces the server."},
			"url": schema.StringAttribute{Optional: true, Computed: true, Validators: []validator.String{upstreamURL()},
				MarkdownDescription: "The MCP endpoint (`mcp`), or the API's base URL (`openapi`: the spec's first server when not set, " +
					"only without a credential). Not with `tunnel`, where AuthProxy shows its internal tunnel address. Moving it to another " +
					"host needs `token_wo` again (a credential never follows a URL), and `identity_headers` and `identity_jwt` set " +
					"explicitly when identity is sent."},
			"spec_url": schema.StringAttribute{Optional: true, Validators: []validator.String{upstreamURL()},
				MarkdownDescription: "`openapi`: where AuthProxy fetches the OpenAPI 3.x spec. A change fetches and compiles it again " +
					"(refreshing an unchanged URL is a dashboard or CLI action)."},
			"spec_document": schema.StringAttribute{Optional: true,
				Validators:          []validator.String{stringRule{desc: "an OpenAPI document", check: specDocumentProblem}},
				MarkdownDescription: "`openapi`: the OpenAPI 3.x document itself (JSON or YAML, 1 MiB at most), e.g. `file(\"openapi.yaml\")`."},
			"auth_type": schema.StringAttribute{Optional: true, Computed: true, Default: stringdefault.StaticString("none"),
				Validators: []validator.String{oneOf("none", "bearer", "api_key", "shared_secret", "token_exchange", "connection")},
				MarkdownDescription: "How AuthProxy authenticates to the upstream: `none`, `bearer` (`token_wo` as a bearer token), " +
					"`api_key` (`token_wo` in `api_key_name`), `shared_secret` (an ADR-008 secret with a timestamp), `token_exchange` " +
					"(a per-user token from your identity provider, `token_exchange`) or `connection` (each user's own third-party token, " +
					"`user_connection`; owners and admins)."},
			"token_wo": schema.StringAttribute{Optional: true, WriteOnly: true, Sensitive: true,
				Validators: []validator.String{secretText(4096)},
				MarkdownDescription: "The bearer token, API key or shared secret (32 characters at least). **Write-only** (Terraform " +
					"1.11+): never stored in state. Sent on create, when `token_wo_version` or `auth_type` changes, and when `url` " +
					"moves to another host. Without it, `shared_secret` has AuthProxy generate one, which isn't stored here."},
			"token_wo_version": schema.Int64Attribute{Optional: true,
				MarkdownDescription: "Change it to send `token_wo` again (a rotation)."},
			"api_key_in": schema.StringAttribute{Optional: true, Validators: []validator.String{oneOf("header", "query")},
				MarkdownDescription: "`api_key`: `header`, or `query` (`openapi` only)."},
			"api_key_name": schema.StringAttribute{Optional: true, Validators: []validator.String{apiKeyName()},
				MarkdownDescription: "`api_key`: the header or query parameter name."},
			"secret_header_name": schema.StringAttribute{Optional: true, Computed: true, Default: stringdefault.StaticString(defaultSecretHeader),
				Validators:          []validator.String{stepHeaderName(defaultSecretHeader)},
				MarkdownDescription: "`shared_secret`: the header carrying it (`X-AuthProxy-Secret`)."},
			"token_exchange": schema.SingleNestedAttribute{Optional: true,
				MarkdownDescription: "`token_exchange`: what to ask the identity provider for (ADR-033). Applied whole on every change.",
				Attributes: map[string]schema.Attribute{
					"identity_provider": schema.StringAttribute{Required: true, Validators: []validator.String{slugValue()},
						MarkdownDescription: "The organization's OIDC identity provider (its slug) that exchanges the token."},
					"subject": schema.StringAttribute{Required: true, Validators: []validator.String{oneOf("idp_token", "authproxy_jwt")},
						MarkdownDescription: "What is exchanged: `idp_token` (the user's IdP token; the provider must keep them) or `authproxy_jwt`."},
					"profile": schema.StringAttribute{Required: true, Validators: []validator.String{oneOf("rfc8693", "entra_obo", "jwt_bearer")},
						MarkdownDescription: "`rfc8693`, `entra_obo` (needs `idp_token` and `scope`) or `jwt_bearer` (needs `authproxy_jwt`)."},
					"audience": schema.StringAttribute{Optional: true, Validators: []validator.String{trimmedText(1, 512)},
						MarkdownDescription: "The token's audience. One of `audience`, `resource`, `scope` is required."},
					"resource": schema.ListAttribute{ElementType: types.StringType, Optional: true,
						Validators:          []validator.List{eachString{rule: absoluteURI(), min: 1, max: 5}},
						MarkdownDescription: "Resource indicators (absolute URIs, 1 to 5)."},
					"scope": schema.StringAttribute{Optional: true, Validators: []validator.String{trimmedText(1, 1024)},
						MarkdownDescription: "Scopes asked for, space-separated."},
					"requested_token_type": schema.StringAttribute{Optional: true, Validators: []validator.String{oneOf("access_token", "jwt")},
						MarkdownDescription: "`access_token` or `jwt`."},
					"subject_token_type": schema.StringAttribute{Optional: true, Validators: []validator.String{absoluteURI()},
						MarkdownDescription: "`authproxy_jwt` with `rfc8693` only: the subject token type URI."},
					"subject_audience": schema.StringAttribute{Optional: true, Validators: []validator.String{trimmedText(1, 512)},
						MarkdownDescription: "`authproxy_jwt` only: the subject JWT's audience (the IdP's issuer when not set)."},
					"header_name": schema.StringAttribute{Optional: true, Validators: []validator.String{tokenHeaderName()},
						MarkdownDescription: "The header the upstream receives the token in (`Authorization: Bearer …` when not set)."},
				}},
			"user_connection": schema.SingleNestedAttribute{Optional: true,
				MarkdownDescription: "`connection`: the connection provider whose user tokens are sent (ADR-049). Linking, changing the " +
					"provider or header, and moving `url` need an owner or admin.",
				Attributes: map[string]schema.Attribute{
					"provider": schema.StringAttribute{Required: true, Validators: []validator.String{slugValue()},
						MarkdownDescription: "The organization's connection provider (its slug)."},
					"header_name": schema.StringAttribute{Optional: true, Computed: true, Default: stringdefault.StaticString(defaultConnectionHdr),
						Validators: []validator.String{stepHeaderName(defaultConnectionHdr)}, MarkdownDescription: "The header (`Authorization`)."},
					"scheme": schema.StringAttribute{Optional: true, Computed: true, Default: stringdefault.StaticString("Bearer"),
						Validators:          []validator.String{oneOf("Bearer", "token", "")},
						MarkdownDescription: "The word before the token: `Bearer`, `token`, or `\"\"` (the token alone)."},
					"required_scopes": strList("Scopes each user's grant must include (among the provider's scopes).", oauthScope(), 50),
				}},
			"identity_headers": schema.BoolAttribute{Optional: true, Computed: true, PlanModifiers: keepBool,
				MarkdownDescription: "Send `X-Auth-*` identity headers and `X-Forwarded-For`. When never set, AuthProxy decides on create " +
					"(on for an https URL you add, off for a public catalog server) and Terraform leaves it as it is."},
			"identity_jwt": schema.BoolAttribute{Optional: true, Computed: true, PlanModifiers: keepBool,
				MarkdownDescription: "Send a signed identity JWT (the attaching site's key). Same default as `identity_headers`."},
			"identity_jwt_header_name": schema.StringAttribute{Optional: true, Computed: true,
				Validators: []validator.String{stepHeaderName(defaultAssertionHeader)},
				MarkdownDescription: "With `identity_jwt = true`: its header (`X-AuthProxy-Assertion` when not set). Without " +
					"`identity_jwt` in the configuration, AuthProxy's value, left as it is."},
			"identity_jwt_audience": schema.StringAttribute{Optional: true, Computed: true, Validators: []validator.String{trimmedText(1, 512)},
				MarkdownDescription: "With `identity_jwt = true`: its `aud` (the server URL when not set). Without `identity_jwt`, AuthProxy's."},
			"identity_jwt_ttl_seconds": schema.Int64Attribute{Optional: true, Computed: true,
				Validators:          []validator.Int64{int64Range{30, 3600}},
				MarkdownDescription: "With `identity_jwt = true`: its lifetime (30-3600 s, 120 when not set). Without `identity_jwt`, AuthProxy's."},
			"timeout_ms": schema.Int64Attribute{Optional: true, Validators: []validator.Int64{int64Range{1000, 120000}},
				MarkdownDescription: "Per-call timeout in ms (1,000-120,000); AuthProxy's built-in values when not set (MCP 10 s, OpenAPI 15 s)."},
			"tool_filter": schema.SingleNestedAttribute{Optional: true,
				MarkdownDescription: "Which tools sites get: `allow` lists the only ones, `deny` hides some. All tools when not set.",
				Attributes: map[string]schema.Attribute{
					"mode":  schema.StringAttribute{Required: true, Validators: []validator.String{oneOf("allow", "deny")}, MarkdownDescription: "`allow` or `deny`."},
					"tools": strList("Tool names (an OpenAPI API's are its operationIds).", stringRule{desc: "a tool name", check: toolNameProblem}, 500),
				}},
			"required_scope": schema.StringAttribute{Optional: true, Validators: []validator.String{trimmedText(1, 128)},
				MarkdownDescription: "A scope callers need for this server's tools (a site can override it)."},
			"enabled": schema.BoolAttribute{Optional: true, Computed: true, Default: booldefault.StaticBool(true),
				MarkdownDescription: "Off: no site serves its tools."},
			"tunnel": schema.SingleNestedAttribute{Optional: true,
				MarkdownDescription: "Serve it through its own AuthProxy Tunnel, with no public URL (ADR-055); run the connector with a key " +
					"from the dashboard or CLI. Not with `url` or `user_connection`. Removing the block needs `url` (back to a public URL; the keys are kept).",
				Attributes: map[string]schema.Attribute{
					"path": schema.StringAttribute{Optional: true, Computed: true, Default: stringdefault.StaticString(""),
						Validators: []validator.String{tunnelPath()}, MarkdownDescription: "The base path on the private server (`/mcp`), or none."},
					"local_url_hint": schema.StringAttribute{Optional: true, Validators: []validator.String{localURLHint()},
						MarkdownDescription: "The private server's address, shown in the connector's run command only."},
				}},
			"mcp_server_id": schema.StringAttribute{Computed: true, PlanModifiers: keep, MarkdownDescription: "AuthProxy's internal id."},
		},
	}
}

func specDocumentProblem(v string) string {
	if v == "" {
		return "must not be empty"
	}
	if utf16Len(v) > maxSpecChars {
		return "is over 1024 KiB"
	}
	return ""
}

func toolNameProblem(v string) string {
	if v == "" || utf16Len(v) > 128 {
		return "must be 1-128 characters"
	}
	return ""
}

func (r *mcpServerResource) IdentitySchema(_ context.Context, _ resource.IdentitySchemaRequest, resp *resource.IdentitySchemaResponse) {
	resp.IdentitySchema = entityIdentitySchema()
}

func (r *mcpServerResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if data := configureData(req, resp); data != nil {
		r.data = data
	}
}

// set: a configured value (unknown counts: it will be one).
func isSet(v attr.Value) bool { return v != nil && !v.IsNull() }

func isKnown(v attr.Value) bool { return v != nil && !v.IsNull() && !v.IsUnknown() }

// ValidateConfig: the cross-field rules of createMcpServerSchema / updateMcpServerSchema that need no state.
func (r *mcpServerResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var c mcpServerModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &c)...)
	if resp.Diagnostics.HasError() {
		return
	}
	bad := func(attr, msg string) {
		resp.Diagnostics.AddAttributeError(path.Root(attr), "Invalid configuration", msg)
	}
	kind := c.Kind.ValueString()
	if c.Kind.IsNull() {
		kind = "mcp"
	}
	auth := c.AuthType.ValueString()
	if c.AuthType.IsNull() {
		auth = "none"
	}
	kindKnown, authKnown := !c.Kind.IsUnknown(), !c.AuthType.IsUnknown()

	if isSet(c.URL) && isSet(c.Tunnel) {
		bad("tunnel", "give url or tunnel, not both")
	}
	if kindKnown && kind == "mcp" {
		if !isSet(c.URL) && !isSet(c.Tunnel) {
			bad("url", "an mcp server needs url (or tunnel)")
		}
		if isSet(c.SpecURL) || isSet(c.SpecDocument) {
			bad("spec_url", `spec_url and spec_document are for kind "openapi" only`)
		}
	}
	if kindKnown && kind == "openapi" {
		if isSet(c.SpecURL) == isSet(c.SpecDocument) {
			bad("spec_url", `kind "openapi" needs exactly one of spec_url and spec_document`)
		}
		if authKnown && auth != "none" && !isSet(c.URL) && !isSet(c.Tunnel) {
			bad("url", "give the API base URL in url when the API has a credential (it is not taken from the spec)")
		}
	}
	if !authKnown {
		return
	}
	if isSet(c.Tunnel) && auth == "connection" {
		bad("tunnel", "a connection server calls a third-party API: it has a public URL")
	}
	takesToken := auth == "bearer" || auth == "api_key" || auth == "shared_secret"
	if !takesToken && (isSet(c.TokenWO) || isSet(c.TokenWOVersion)) {
		bad("token_wo", `token_wo and token_wo_version are for auth_type "bearer", "api_key" or "shared_secret"`)
	}
	if auth == "shared_secret" && isKnown(c.TokenWO) && utf16Len(c.TokenWO.ValueString()) < minSharedSecret {
		bad("token_wo", "a shared secret needs at least 32 characters (or leave token_wo out to have AuthProxy generate one)")
	}
	if isSet(c.TokenWOVersion) && !isSet(c.TokenWO) {
		bad("token_wo_version", "rotates token_wo: set token_wo too")
	}
	if auth == "api_key" {
		if !isSet(c.APIKeyIn) || !isSet(c.APIKeyName) {
			bad("api_key_in", `auth_type "api_key" needs api_key_in and api_key_name`)
		}
		if c.APIKeyIn.ValueString() == "query" && kindKnown && kind != "openapi" {
			bad("api_key_in", `a query-string key is only for kind "openapi"`)
		}
		if c.APIKeyIn.ValueString() == "header" && isKnown(c.APIKeyName) && credentialHeaderDeny[strings.ToLower(c.APIKeyName.ValueString())] {
			bad("api_key_name", c.APIKeyName.ValueString()+" cannot carry an API key")
		}
	} else if isSet(c.APIKeyIn) || isSet(c.APIKeyName) {
		bad("api_key_in", `api_key_in and api_key_name are for auth_type "api_key"`)
	}
	if auth != "shared_secret" && isKnown(c.SecretHeaderName) && c.SecretHeaderName.ValueString() != defaultSecretHeader {
		bad("secret_header_name", `is for auth_type "shared_secret"`)
	}
	if (auth == "token_exchange") != isSet(c.TokenExchange) {
		bad("token_exchange", `the token_exchange block goes with auth_type "token_exchange" (and only with it)`)
	}
	if (auth == "connection") != isSet(c.Connection) {
		bad("user_connection", `the user_connection block goes with auth_type "connection" (and only with it)`)
	}
	if isKnown(c.TokenExchange) {
		var te exchangeTargetModel
		resp.Diagnostics.Append(c.TokenExchange.As(ctx, &te, basetypes.ObjectAsOptions{})...)
		checkExchangeTarget(&te, &resp.Diagnostics)
	}
	// The JWT's settings go with identity_jwt = true (AuthProxy keeps no settings for an assertion that is off).
	jwtSettings := isSet(c.IdentityJWTAudience) || isSet(c.IdentityJWTHeaderName) || isSet(c.IdentityJWTTTLSeconds)
	if jwtSettings && !c.IdentityJWT.IsUnknown() && !c.IdentityJWT.ValueBool() {
		bad("identity_jwt", "identity_jwt_header_name, identity_jwt_audience and identity_jwt_ttl_seconds need identity_jwt = true")
	}
	// ADR-032 §6 / ADR-045: credentials to a REST API, shared secrets and identity travel over https only.
	if isKnown(c.URL) && !strings.HasPrefix(c.URL.ValueString(), "https://") {
		switch {
		case kindKnown && kind == "openapi" && auth != "none":
			bad("url", "an API base URL must use https when a token or key is configured")
		case auth == "shared_secret":
			bad("url", "a shared secret is sent only over https: use an https URL")
		case c.IdentityHeaders.ValueBool() || c.IdentityJWT.ValueBool():
			bad("url", "the user's identity is sent only over https: use an https URL or turn identity off")
		}
	}
}

// Header names an owner may not put an API key in (CREDENTIAL_HEADER_DENY in mcp-servers.ts).
var credentialHeaderDeny = map[string]bool{"host": true, "content-length": true, "content-type": true, "transfer-encoding": true,
	"connection": true, "keep-alive": true, "te": true, "trailer": true, "upgrade": true, "cookie": true, "accept": true, "accept-encoding": true}

// checkExchangeTarget mirrors tokenExchangeTargetSchema's superRefine.
func checkExchangeTarget(te *exchangeTargetModel, diags *diag.Diagnostics) {
	at := path.Root("token_exchange")
	bad := func(attr, msg string) { diags.AddAttributeError(at.AtName(attr), "Invalid configuration", msg) }
	if !isSet(te.Audience) && !isSet(te.Resource) && !isSet(te.Scope) {
		bad("audience", "set at least one of audience, resource or scope, so the token is bound to this upstream")
	}
	subject, profile := te.Subject.ValueString(), te.Profile.ValueString()
	if te.Subject.IsUnknown() || te.Profile.IsUnknown() {
		return
	}
	if profile == "entra_obo" {
		if subject != "idp_token" {
			bad("subject", "Entra on-behalf-of needs the user's IdP token (idp_token)")
		}
		if !isSet(te.Scope) {
			bad("scope", "Entra on-behalf-of needs a scope (e.g. api://<backend>/.default)")
		}
	}
	if profile == "jwt_bearer" && subject != "authproxy_jwt" {
		bad("subject", "the JWT bearer grant needs the AuthProxy-signed JWT (authproxy_jwt)")
	}
	if isSet(te.SubjectTokenType) && !(subject == "authproxy_jwt" && profile == "rfc8693") {
		bad("subject_token_type", "only for subject authproxy_jwt with profile rfc8693")
	}
	if isSet(te.SubjectAudience) && subject != "authproxy_jwt" {
		bad("subject_audience", "only for subject authproxy_jwt")
	}
}

// ModifyPlan: the organization, the computed URL, and the rules that compare with state (credentials and identity never
// follow a URL to another host).
func (r *mcpServerResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	planOrganization(ctx, r.data, req, resp, "mcp_server_id")
	if req.Plan.Raw.IsNull() || resp.Diagnostics.HasError() {
		return
	}
	var plan, cfg mcpServerModel
	resp.Diagnostics.Append(resp.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	creating := req.State.Raw.IsNull()
	var state mcpServerModel
	if !creating {
		resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
		if resp.Diagnostics.HasError() {
			return
		}
	}
	// url: the configured one; else AuthProxy's (the spec's first server, taken on create only; the tunnel address), kept
	// while the tunnel doesn't change.
	if cfg.URL.IsNull() {
		switch {
		case creating, tunnelPathOf(ctx, plan.Tunnel) != tunnelPathOf(ctx, state.Tunnel):
			plan.URL = types.StringUnknown()
		default:
			plan.URL = state.URL
		}
		resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("url"), plan.URL)...)
	}
	r.planIdentityJWT(ctx, creating, &cfg, &state, resp)
	if !creating && isSet(state.Tunnel) && plan.Tunnel.IsNull() && cfg.URL.IsNull() {
		resp.Diagnostics.AddAttributeError(path.Root("url"), "Missing value",
			"removing the tunnel needs url: AuthProxy switches the server back to a public URL")
	}
	// ADR-045: identity never follows a URL to another host silently: the change says again what the new host receives.
	if !creating && r.urlMoved(&plan, &state) && (state.IdentityHeaders.ValueBool() || state.IdentityJWT.ValueBool()) &&
		(!isSet(cfg.IdentityHeaders) || !isSet(cfg.IdentityJWT)) {
		resp.Diagnostics.AddAttributeError(path.Root("identity_headers"), "Missing value",
			"the server moves to another host and receives the user's identity today: set identity_headers and identity_jwt "+
				"explicitly, so the change says what the new host receives")
	}
	auth := plan.AuthType.ValueString()
	takesToken := auth == "bearer" || auth == "api_key" || auth == "shared_secret"
	if plan.AuthType.IsUnknown() || !takesToken {
		return
	}
	if creating {
		if (auth == "bearer" || auth == "api_key") && !isSet(cfg.TokenWO) {
			resp.Diagnostics.AddAttributeError(path.Root("token_wo"), "Missing value", `auth_type "`+auth+`" needs token_wo`)
		}
		if auth == "shared_secret" && !isSet(cfg.TokenWO) {
			resp.Diagnostics.AddAttributeWarning(path.Root("token_wo"), "AuthProxy generates the shared secret",
				"Without token_wo, AuthProxy generates the shared secret and shows it once; Terraform doesn't store it. Configure "+
					"the upstream with a secret you give in token_wo, or rotate it in the dashboard or with the CLI to read a new one.")
		}
		return
	}
	moved := r.urlMoved(&plan, &state)
	switched := !plan.AuthType.Equal(state.AuthType)
	if (moved || (switched && auth != "shared_secret")) && !isSet(cfg.TokenWO) {
		why := "moves to another host (a credential never follows a URL)"
		if !moved {
			why = "switches auth_type to " + auth
		}
		resp.Diagnostics.AddAttributeError(path.Root("token_wo"), "Missing value", "set token_wo: the server "+why)
	}
	if switched && auth == "shared_secret" && !isSet(cfg.TokenWO) {
		resp.Diagnostics.AddAttributeWarning(path.Root("token_wo"), "AuthProxy generates the shared secret",
			"Without token_wo, AuthProxy generates the new shared secret and shows it once; Terraform doesn't store it.")
	}
}

// tunnelPathOf: the tunnel's path, or "\x00none" without a tunnel (the hint alone never changes the URL).
func tunnelPathOf(ctx context.Context, o types.Object) string {
	if !isKnown(o) {
		if o.IsUnknown() {
			return "\x00unknown"
		}
		return "\x00none"
	}
	var t tunnelModel
	o.As(ctx, &t, basetypes.ObjectAsOptions{})
	if t.Path.IsUnknown() {
		return "\x00unknown"
	}
	return t.Path.ValueString()
}

// planIdentityJWT plans the JWT's settings. With identity_jwt in the configuration: the configured ones, defaults for
// the rest (sent whole); off, AuthProxy keeps none (the defaults are shown). Without it: AuthProxy's, left as they are
// (unknown on create, where AuthProxy decides).
func (r *mcpServerResource) planIdentityJWT(ctx context.Context, creating bool, cfg, state *mcpServerModel, resp *resource.ModifyPlanResponse) {
	header, aud, ttl := cfg.IdentityJWTHeaderName, cfg.IdentityJWTAudience, cfg.IdentityJWTTTLSeconds
	switch {
	case cfg.IdentityJWT.IsUnknown():
		header, aud, ttl = types.StringUnknown(), types.StringUnknown(), types.Int64Unknown()
	case isKnown(cfg.IdentityJWT):
		if header.IsNull() {
			header = types.StringValue(defaultAssertionHeader)
		}
		if ttl.IsNull() {
			ttl = types.Int64Value(120)
		}
	case creating:
		header, aud, ttl = types.StringUnknown(), types.StringUnknown(), types.Int64Unknown()
	default:
		header, aud, ttl = state.IdentityJWTHeaderName, state.IdentityJWTAudience, state.IdentityJWTTTLSeconds
	}
	resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("identity_jwt_header_name"), header)...)
	resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("identity_jwt_audience"), aud)...)
	resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("identity_jwt_ttl_seconds"), ttl)...)
}

// urlMoved: whether the apply moves the server to another origin (a new URL's host, or to or from its tunnel; a path
// change on the tunnel keeps its origin).
func (r *mcpServerResource) urlMoved(plan, state *mcpServerModel) bool {
	if !plan.Tunnel.Equal(state.Tunnel) && (plan.Tunnel.IsNull() || state.Tunnel.IsNull()) {
		return true
	}
	if plan.URL.IsUnknown() {
		return false
	}
	return originOf(plan.URL.ValueString()) != originOf(state.URL.ValueString())
}

// tokenDue: whether this update sends token_wo (Terraform can't compare a write-only value): its version changed, the
// auth type changed, or the server moves to another host (AuthProxy refuses a move without the credential).
func (r *mcpServerResource) tokenDue(plan, state *mcpServerModel) bool {
	return !plan.TokenWOVersion.Equal(state.TokenWOVersion) || !plan.AuthType.Equal(state.AuthType) || r.urlMoved(plan, state)
}

// authSends: which auth inputs a write sends. On update, the type, the token-exchange target and the connection link
// only when they change (or, for the target, on a host move, which AuthProxy refuses without it): sent again, AuthProxy
// re-checks them against the identity provider, the connection provider and every attached site, so an unrelated
// change could start failing after a change elsewhere.
type authSends struct{ authType, exchange, connection bool }

var sendAllAuth = authSends{true, true, true}

// authFields adds the auth inputs of the planned auth type (the token only when given).
func (m *mcpServerModel) authFields(ctx context.Context, b map[string]any, token string, send authSends) diag.Diagnostics {
	var diags diag.Diagnostics
	auth := m.AuthType.ValueString()
	if send.authType {
		b["authType"] = auth
	}
	if token != "" {
		b["token"] = token
	}
	switch auth {
	case "api_key":
		b["apiKeyIn"], b["apiKeyName"] = m.APIKeyIn.ValueString(), m.APIKeyName.ValueString()
	case "shared_secret":
		b["secretHeaderName"] = m.SecretHeaderName.ValueString()
	case "token_exchange":
		if !send.exchange {
			break
		}
		var te exchangeTargetModel
		diags.Append(m.TokenExchange.As(ctx, &te, basetypes.ObjectAsOptions{})...)
		t := map[string]any{"identityProvider": te.IdentityProvider.ValueString(), "subject": te.Subject.ValueString(), "profile": te.Profile.ValueString()}
		for k, v := range map[string]types.String{"audience": te.Audience, "scope": te.Scope, "requestedTokenType": te.RequestedTokenType,
			"subjectTokenType": te.SubjectTokenType, "subjectAudience": te.SubjectAudience, "headerName": te.HeaderName} {
			if isKnown(v) {
				t[k] = v.ValueString()
			}
		}
		if isKnown(te.Resource) {
			t["resource"] = listStrings(te.Resource)
		}
		b["tokenExchange"] = t
	case "connection":
		if !send.connection {
			break
		}
		var c connectionModel
		diags.Append(m.Connection.As(ctx, &c, basetypes.ObjectAsOptions{})...)
		b["connection"] = map[string]any{"provider": c.Provider.ValueString(), "headerName": c.HeaderName.ValueString(),
			"scheme": c.Scheme.ValueString(), "requiredScopes": listStrings(c.RequiredScopes)}
	}
	return diags
}

// identityFields adds identityHeaders / identityAssertion when the configuration sets them (else AuthProxy decides on
// create and keeps them on update). The JWT's whole config is sent: a setting removed goes back to its default.
func (m *mcpServerModel) identityFields(b map[string]any, cfg *mcpServerModel) {
	if isKnown(cfg.IdentityHeaders) {
		b["identityHeaders"] = cfg.IdentityHeaders.ValueBool()
	}
	if !isKnown(cfg.IdentityJWT) {
		return
	}
	if !cfg.IdentityJWT.ValueBool() {
		b["identityAssertion"] = map[string]any{"method": "none"}
		return
	}
	conf := map[string]any{"headerName": m.IdentityJWTHeaderName.ValueString(), "ttlSeconds": m.IdentityJWTTTLSeconds.ValueInt64()}
	if isKnown(m.IdentityJWTAudience) {
		conf["audience"] = m.IdentityJWTAudience.ValueString()
	}
	b["identityAssertion"] = map[string]any{"method": "signed_jwt", "config": conf}
}

func (m *mcpServerModel) specInput() map[string]any {
	if isKnown(m.SpecURL) {
		return map[string]any{"url": m.SpecURL.ValueString()}
	}
	return map[string]any{"document": m.SpecDocument.ValueString()}
}

func (m *mcpServerModel) tunnelInput(ctx context.Context) (map[string]any, diag.Diagnostics) {
	var t tunnelModel
	diags := m.Tunnel.As(ctx, &t, basetypes.ObjectAsOptions{})
	in := map[string]any{"path": t.Path.ValueString(), "localUrlHint": nil}
	if isKnown(t.LocalURLHint) {
		in["localUrlHint"] = t.LocalURLHint.ValueString()
	}
	return in, diags
}

func (m *mcpServerModel) toolFilterInput(ctx context.Context) (any, diag.Diagnostics) {
	if !isKnown(m.ToolFilter) {
		return nil, nil
	}
	var f toolFilterModel
	diags := m.ToolFilter.As(ctx, &f, basetypes.ObjectAsOptions{})
	return map[string]any{"mode": f.Mode.ValueString(), "tools": listStrings(f.Tools)}, diags
}

// createBody is mcp_servers_create's input.
func (m *mcpServerModel) createBody(ctx context.Context, cfg *mcpServerModel, token string) (map[string]any, diag.Diagnostics) {
	var diags diag.Diagnostics
	b := map[string]any{"name": m.Name.ValueString(), "kind": m.Kind.ValueString(), "enabled": m.Enabled.ValueBool()}
	if s := m.Slug.ValueString(); !m.Slug.IsUnknown() && s != "" {
		b["slug"] = s
	}
	if d := m.Description.ValueString(); d != "" {
		b["description"] = d
	}
	if isKnown(cfg.URL) {
		b["url"] = cfg.URL.ValueString()
	}
	if isKnown(m.Tunnel) {
		t, d := m.tunnelInput(ctx)
		diags.Append(d...)
		b["tunnel"] = t
	}
	if m.Kind.ValueString() == "openapi" {
		b["spec"] = m.specInput()
	}
	diags.Append(m.authFields(ctx, b, token, sendAllAuth)...)
	m.identityFields(b, cfg)
	if isKnown(m.TimeoutMS) {
		b["timeoutMs"] = m.TimeoutMS.ValueInt64()
	}
	if f, d := m.toolFilterInput(ctx); f != nil {
		diags.Append(d...)
		b["toolFilter"] = f
	}
	if isKnown(m.RequiredScope) {
		b["requiredScope"] = m.RequiredScope.ValueString()
	}
	return b, diags
}

// updateBody is mcp_servers_update's input: every managed field (null where the API removes, as an omitted field is
// kept). The spec and the tunnel only when they change (a sent spec is fetched and compiled again).
func (m *mcpServerModel) updateBody(ctx context.Context, cfg, state *mcpServerModel, token string, moved bool) (map[string]any, diag.Diagnostics) {
	var diags diag.Diagnostics
	b := map[string]any{"name": m.Name.ValueString(), "description": m.Description.ValueString(), "enabled": m.Enabled.ValueBool()}
	if isKnown(cfg.URL) && (cfg.URL.ValueString() != state.URL.ValueString() || !isKnown(m.Tunnel) && isKnown(state.Tunnel)) {
		b["url"] = cfg.URL.ValueString()
	}
	switch {
	case isKnown(m.Tunnel) && !m.Tunnel.Equal(state.Tunnel):
		t, d := m.tunnelInput(ctx)
		diags.Append(d...)
		b["tunnel"] = t
	case !isKnown(m.Tunnel) && isKnown(state.Tunnel):
		b["tunnel"] = map[string]any{"disable": true}
	}
	if m.Kind.ValueString() == "openapi" && (!m.SpecURL.Equal(state.SpecURL) || !m.SpecDocument.Equal(state.SpecDocument)) {
		b["spec"] = m.specInput()
	}
	switched := !m.AuthType.Equal(state.AuthType)
	diags.Append(m.authFields(ctx, b, token, authSends{
		authType:   switched,
		exchange:   switched || moved || !m.TokenExchange.Equal(state.TokenExchange),
		connection: switched || !m.Connection.Equal(state.Connection),
	})...)
	m.identityFields(b, cfg)
	b["timeoutMs"] = nil
	if isKnown(m.TimeoutMS) {
		b["timeoutMs"] = m.TimeoutMS.ValueInt64()
	}
	f, d := m.toolFilterInput(ctx)
	diags.Append(d...)
	b["toolFilter"] = f
	b["requiredScope"] = nil
	if isKnown(m.RequiredScope) {
		b["requiredScope"] = m.RequiredScope.ValueString()
	}
	return b, diags
}

func optStr(p *string) types.String {
	if p == nil {
		return types.StringNull()
	}
	return types.StringValue(*p)
}

// fromView copies the API's view into the model. token_wo is never read back; spec_document is kept (the view only says
// the spec was given inline).
func (m *mcpServerModel) fromView(org string, v mcpServerView) {
	m.Organization = types.StringValue(org)
	m.Slug = types.StringValue(v.Slug)
	m.ID = types.StringValue(org + "/" + v.Slug)
	m.MCPServerID = types.StringValue(v.ID)
	m.Name = types.StringValue(v.Name)
	m.Description = types.StringValue("")
	if v.Description != nil {
		m.Description = types.StringValue(*v.Description)
	}
	m.Kind = types.StringValue(v.Kind)
	m.URL = types.StringValue(v.URL)
	m.TokenWO = types.StringNull()
	switch {
	case v.OpenAPI == nil:
		m.SpecURL, m.SpecDocument = types.StringNull(), types.StringNull()
	case v.OpenAPI.Source == "url":
		m.SpecURL, m.SpecDocument = optStr(v.OpenAPI.SourceURL), types.StringNull()
	default:
		m.SpecURL = types.StringNull()
		if !isKnown(m.SpecDocument) {
			m.SpecDocument = types.StringNull()
		}
	}
	a := v.Auth
	m.AuthType = types.StringValue(a.Type)
	m.APIKeyIn, m.APIKeyName = types.StringNull(), types.StringNull()
	m.SecretHeaderName = types.StringValue(defaultSecretHeader)
	m.TokenExchange = types.ObjectNull(exchangeTargetAttrTypes)
	m.Connection = types.ObjectNull(connectionAttrTypes)
	switch a.Type {
	case "api_key":
		m.APIKeyIn, m.APIKeyName = types.StringValue(a.In), types.StringValue(a.Name)
	case "shared_secret":
		m.SecretHeaderName = types.StringValue(a.HeaderName)
	case "token_exchange":
		if te := a.TokenExchange; te != nil {
			resource := types.ListNull(types.StringType)
			if te.Resource != nil {
				resource = stringList(te.Resource)
			}
			m.TokenExchange = types.ObjectValueMust(exchangeTargetAttrTypes, map[string]attr.Value{
				"identity_provider": types.StringValue(te.IdentityProvider), "subject": types.StringValue(te.Subject),
				"profile": types.StringValue(te.Profile), "audience": optStr(te.Audience), "resource": resource,
				"scope": optStr(te.Scope), "requested_token_type": optStr(te.RequestedTokenType),
				"subject_token_type": optStr(te.SubjectTokenType), "subject_audience": optStr(te.SubjectAudience),
				"header_name": optStr(te.HeaderName)})
		}
	case "connection":
		if c := a.Connection; c != nil {
			scopes := c.RequiredScopes
			if scopes == nil {
				scopes = []string{}
			}
			m.Connection = types.ObjectValueMust(connectionAttrTypes, map[string]attr.Value{
				"provider": optStr(c.Provider), "header_name": types.StringValue(c.HeaderName),
				"scheme": types.StringValue(c.Scheme), "required_scopes": stringList(scopes)})
		}
	}
	m.IdentityHeaders = types.BoolValue(v.Identity.Headers)
	m.IdentityJWT = types.BoolValue(v.Identity.SignedJWT != nil)
	m.IdentityJWTHeaderName, m.IdentityJWTTTLSeconds = types.StringValue(defaultAssertionHeader), types.Int64Value(120)
	m.IdentityJWTAudience = types.StringNull()
	if j := v.Identity.SignedJWT; j != nil {
		m.IdentityJWTHeaderName, m.IdentityJWTTTLSeconds = types.StringValue(j.HeaderName), types.Int64Value(j.TTLSeconds)
		if !j.AudienceIsDefault {
			m.IdentityJWTAudience = types.StringValue(j.Audience)
		}
	}
	m.TimeoutMS = optInt64(v.TimeoutMS)
	m.ToolFilter = types.ObjectNull(toolFilterAttrTypes)
	if f := v.ToolFilter; f != nil {
		tools := f.Tools
		if tools == nil {
			tools = []string{}
		}
		m.ToolFilter = types.ObjectValueMust(toolFilterAttrTypes, map[string]attr.Value{"mode": types.StringValue(f.Mode), "tools": stringList(tools)})
	}
	m.RequiredScope = optStr(v.RequiredScope)
	m.Enabled = types.BoolValue(v.Enabled)
	m.Tunnel = types.ObjectNull(tunnelAttrTypes)
	if t := v.Tunnel; t != nil && t.Active {
		m.Tunnel = types.ObjectValueMust(tunnelAttrTypes, map[string]attr.Value{"path": types.StringValue(t.Path), "local_url_hint": optStr(t.LocalURLHint)})
	}
}

func (r *mcpServerResource) path(org string, slug ...string) string {
	return client.Path(append([]string{"api", org, "mcp-servers"}, slug...)...)
}

func (r *mcpServerResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan, cfg mcpServerModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	org := plan.Organization.ValueString()
	body, diags := plan.createBody(ctx, &cfg, cfg.TokenWO.ValueString())
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	var out mcpServerEnvelope
	if err := r.data.client.Do(ctx, http.MethodPost, r.path(org), nil, body, &out); err != nil {
		addError(&resp.Diagnostics, "Could not create the MCP server", err)
		return
	}
	version, doc := plan.TokenWOVersion, plan.SpecDocument
	plan.fromView(org, out.MCPServer)
	plan.TokenWOVersion = version
	if plan.Kind.ValueString() == "openapi" && plan.SpecURL.IsNull() {
		plan.SpecDocument = doc
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
	resp.Diagnostics.Append(resp.Identity.Set(ctx, entityIdentity(org, out.MCPServer.Slug))...)
}

func (r *mcpServerResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state mcpServerModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	org, slug := state.Organization.ValueString(), state.Slug.ValueString()
	var out mcpServerEnvelope
	err := r.data.client.Do(ctx, http.MethodGet, r.path(org, slug), nil, nil, &out)
	if client.IsNotFound(err) {
		if orgErr := goneOrError(ctx, r.data.client, org, "mcp-servers", err); orgErr != nil {
			addError(&resp.Diagnostics, "Could not read the MCP server", orgErr)
			return
		}
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		addError(&resp.Diagnostics, "Could not read the MCP server", err)
		return
	}
	version := state.TokenWOVersion
	state.fromView(org, out.MCPServer)
	state.TokenWOVersion = version
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
	resp.Diagnostics.Append(resp.Identity.Set(ctx, entityIdentity(org, slug))...)
}

func (r *mcpServerResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state, cfg mcpServerModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	token := ""
	if r.tokenDue(&plan, &state) {
		token = cfg.TokenWO.ValueString()
	}
	org, slug := plan.Organization.ValueString(), plan.Slug.ValueString()
	body, diags := plan.updateBody(ctx, &cfg, &state, token, r.urlMoved(&plan, &state))
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	var out mcpServerEnvelope
	if err := r.data.client.Do(ctx, http.MethodPatch, r.path(org, slug), nil, body, &out); err != nil {
		addError(&resp.Diagnostics, "Could not update the MCP server", err)
		return
	}
	version, doc := plan.TokenWOVersion, plan.SpecDocument
	plan.fromView(org, out.MCPServer)
	plan.TokenWOVersion = version
	if plan.Kind.ValueString() == "openapi" && plan.SpecURL.IsNull() {
		plan.SpecDocument = doc
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
	resp.Diagnostics.Append(resp.Identity.Set(ctx, entityIdentity(org, slug))...)
}

func (r *mcpServerResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state mcpServerModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	org, slug := state.Organization.ValueString(), state.Slug.ValueString()
	// ADR-059 §4.1: `confirm` names the target again. A server still attached to a site answers 409 `in_use`.
	err := r.data.client.Do(ctx, http.MethodDelete, r.path(org, slug), url.Values{"confirm": {slug}}, nil, nil)
	if client.IsNotFound(err) {
		err = goneOrError(ctx, r.data.client, org, "mcp-servers", err)
	}
	if err != nil {
		addError(&resp.Diagnostics, "Could not delete the MCP server", err)
	}
}

func (r *mcpServerResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	importEntity(ctx, req, resp)
}
