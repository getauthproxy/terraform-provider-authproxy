package provider

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/identityschema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/getauthproxy/terraform-provider-authproxy/internal/client"
)

// The seven site attachments (x-resources `attachments`, ADR-067 §6.1): an organization entity (or a rate-limit
// scope / tool rule) attached to a site with the registry's sites_attach_* / sites_detach_* and read back from
// sites_get. One implementation, one attachmentKind per resource. The id is `<organization>/<site>/<key>`. There is no
// update operation: attach is idempotent and re-sends the attachment's settings (position, policy, MCP namespace and
// overrides), so a change of those is an in-place re-attach; a change of the site or the key replaces it. An
// attachment removed outside Terraform is missing from the site on refresh, so the next plan re-creates it.

var (
	namespaceRE = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)
	// TOOL_RULE_PATTERN (schemas/rate-limit-policy.ts): `<ns>__<tool>` or `<ns>__*`.
	toolRuleRE = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}__(?:\*|[A-Za-z0-9_.-]{1,128})$`)
)

type attachmentKind struct {
	typeName  string     // after "authproxy_"
	segment   string     // the path under sites/<site>/ before attach|detach
	keyAttr   string     // the attribute naming what is attached (also the identity's third attribute)
	keyInput  string     // its field in the attach / detach input
	keyRule   stringRule // its plan-time check
	keyDoc    string
	siteField string // where sites_get shows it ("rateLimits" for the two rate-limit kinds)
	position  bool   // the attach takes a `position` (identity providers, access policies, MCP servers)
	policy    bool   // a rate-limit policy slug, re-attached in place (the scope / tool names the attachment)
	mcp       bool   // namespace, enabled and the per-site overrides of sites_attach_mcp_server
	summary   string
}

var attachmentKinds = []attachmentKind{
	{typeName: "site_identity_provider", segment: "identity-providers", keyAttr: "identity_provider", keyInput: "identityProvider",
		keyRule: slugValue(), keyDoc: "The identity provider's slug: a built-in (`google`, `github`, `microsoft`) or the organization's own.",
		siteField: "identityProviders", position: true,
		summary: "Offers an identity provider on a site's sign-in page. A web site keeps at least one: detaching the last one is " +
			"refused by AuthProxy, so destroying it only removes it from state (with a warning) and it stays until the site goes. " +
			"A new site already has the built-ins it was created with: attaching one of those adopts it."},
	{typeName: "site_access_policy", segment: "access-policies", keyAttr: "access_policy", keyInput: "accessPolicy",
		keyRule: slugValue(), keyDoc: "The access policy's slug.", siteField: "accessPolicies", position: true,
		summary: "Attaches an access policy to a site: the union of its policies decides who gets in (none attached = nobody)."},
	{typeName: "site_service_account", segment: "service-accounts", keyAttr: "service_account", keyInput: "serviceAccount",
		keyRule: slugValue(), keyDoc: "The service account's slug.", siteField: "serviceAccounts",
		summary: "Lets a service account's tokens work on an MCP or API site. Detaching it revokes the tokens it got there by token exchange."},
	{typeName: "site_mcp_server", segment: "mcp-servers", keyAttr: "mcp_server", keyInput: "mcpServer",
		keyRule: slugValue(), keyDoc: "The MCP server's (or REST API's) slug.", siteField: "mcpServers", position: true, mcp: true,
		summary: "Federates an MCP server or REST API on an MCP site, under a namespace, with optional per-site overrides."},
	{typeName: "site_registered_client", segment: "registered-clients", keyAttr: "registered_client", keyInput: "registeredClient",
		keyRule: slugValue(), keyDoc: "The registered client's slug.", siteField: "registeredClients",
		summary: "Lets a registered OAuth client get tokens on an MCP or API site. Detaching it revokes its tokens there."},
	{typeName: "site_rate_limit_policy", segment: "rate-limit-policies", keyAttr: "scope", keyInput: "scope",
		keyRule: oneOf("caller", "site"), keyDoc: "`caller` (each caller's own bucket) or `site` (the site's total bearer traffic). One policy per scope.",
		siteField: "rateLimits", policy: true,
		summary: "Limits an MCP or API site's bearer traffic with a rate-limit policy, for one scope."},
	{typeName: "site_tool_rate_limit_policy", segment: "rate-limit-policies/tools", keyAttr: "tool", keyInput: "tool",
		keyRule:   matches(toolRuleRE, "a federated tool name like github__create_issue, or github__* for every tool of a server"),
		keyDoc:    "A federated tool name (`<namespace>__<tool>`) or `<namespace>__*`; the namespace must be one of the site's MCP servers'.",
		siteField: "rateLimits", policy: true,
		summary: "Limits one federated tool (or every tool of a server) per caller on a federated MCP site."},
}

func attachmentResources() []func() resource.Resource {
	var out []func() resource.Resource
	for _, k := range attachmentKinds {
		kind := k
		out = append(out, func() resource.Resource { return &siteAttachmentResource{kind: kind} })
	}
	return out
}

type siteAttachmentResource struct {
	kind attachmentKind
	data *providerData
}

var (
	_ resource.ResourceWithConfigure   = (*siteAttachmentResource)(nil)
	_ resource.ResourceWithImportState = (*siteAttachmentResource)(nil)
	_ resource.ResourceWithIdentity    = (*siteAttachmentResource)(nil)
	_ resource.ResourceWithModifyPlan  = (*siteAttachmentResource)(nil)
)

// attachmentState: what one attachment looks like on the site (found = it is there).
type attachmentState struct {
	found         bool
	position      int64
	policy        string
	namespace     string
	enabled       bool
	filter        *toolFilterView
	requiredScope *string
}

type toolFilterView struct {
	Mode  string   `json:"mode"`
	Tools []string `json:"tools"`
}

type siteRef struct {
	Slug string `json:"slug"`
}

type siteAttachmentsView struct {
	IdentityProviders []siteRef `json:"identityProviders"`
	AccessPolicies    []siteRef `json:"accessPolicies"`
	ServiceAccounts   []siteRef `json:"serviceAccounts"`
	MCPServers        []struct {
		Slug                  string          `json:"slug"`
		Namespace             string          `json:"namespace"`
		Enabled               bool            `json:"enabled"`
		AttachmentEnabled     *bool           `json:"attachmentEnabled"`
		ToolFilterOverride    *toolFilterView `json:"toolFilterOverride"`
		RequiredScopeOverride *string         `json:"requiredScopeOverride"`
	} `json:"mcpServers"`
	RegisteredClients []siteRef `json:"registeredClients"`
	RateLimits        struct {
		Caller *siteRef `json:"caller"`
		Site   *siteRef `json:"site"`
		Tools  []struct {
			Tool   string  `json:"tool"`
			Policy siteRef `json:"policy"`
		} `json:"tools"`
	} `json:"rateLimits"`
}

type siteEnvelope struct {
	Site siteAttachmentsView `json:"site"`
}

// find: the attachment named key on the site.
func (k attachmentKind) find(v siteAttachmentsView, key string) attachmentState {
	inList := func(list []siteRef) attachmentState {
		for i, e := range list {
			if e.Slug == key {
				return attachmentState{found: true, position: int64(i)}
			}
		}
		return attachmentState{}
	}
	switch k.typeName {
	case "site_identity_provider":
		return inList(v.IdentityProviders)
	case "site_access_policy":
		return inList(v.AccessPolicies)
	case "site_service_account":
		return inList(v.ServiceAccounts)
	case "site_registered_client":
		return inList(v.RegisteredClients)
	case "site_mcp_server":
		for i, e := range v.MCPServers {
			if e.Slug == key {
				enabled := e.Enabled
				if e.AttachmentEnabled != nil {
					enabled = *e.AttachmentEnabled
				}
				return attachmentState{found: true, position: int64(i), namespace: e.Namespace, enabled: enabled,
					filter: e.ToolFilterOverride, requiredScope: e.RequiredScopeOverride}
			}
		}
	case "site_rate_limit_policy":
		ref := v.RateLimits.Caller
		if key == "site" {
			ref = v.RateLimits.Site
		}
		if ref != nil {
			return attachmentState{found: true, policy: ref.Slug}
		}
	case "site_tool_rate_limit_policy":
		for _, t := range v.RateLimits.Tools {
			if t.Tool == key {
				return attachmentState{found: true, policy: t.Policy.Slug}
			}
		}
	}
	return attachmentState{}
}

func (r *siteAttachmentResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_" + r.kind.typeName
}

func (r *siteAttachmentResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	k := r.kind
	replace := []planmodifier.String{stringplanmodifier.RequiresReplace(), stringplanmodifier.UseStateForUnknown()}
	attrs := map[string]schema.Attribute{
		"id": schema.StringAttribute{Computed: true, PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			MarkdownDescription: "`<organization>/<site>/<" + k.keyAttr + ">`, also the import id."},
		"organization": schema.StringAttribute{Optional: true, Computed: true, PlanModifiers: replace,
			Validators:          []validator.String{slugValue()},
			MarkdownDescription: "The organization's slug; the provider's `organization` when not set."},
		"site": schema.StringAttribute{Required: true, PlanModifiers: replace, Validators: []validator.String{slugValue()},
			MarkdownDescription: "The site's slug. Changing it moves the attachment (detach, then attach to the new site)."},
		k.keyAttr: schema.StringAttribute{Required: true, PlanModifiers: replace, Validators: []validator.String{k.keyRule},
			MarkdownDescription: k.keyDoc + " Changing it replaces the attachment."},
	}
	if k.position {
		attrs["position"] = schema.Int64Attribute{Optional: true, Computed: true, Validators: []validator.Int64{int64Range{0, 1000}},
			PlanModifiers: []planmodifier.Int64{int64planmodifier.UseStateForUnknown()},
			MarkdownDescription: "0-based place among the site's attachments of this kind (sign-in button / display / federation " +
				"order); the others shift. Not set: added last, and Terraform leaves the order alone (the attribute then shows the " +
				"current place). Give every attachment of a site that sets it a distinct position, or they keep moving one another."}
	}
	if k.policy {
		attrs["policy"] = schema.StringAttribute{Required: true, Validators: []validator.String{slugValue()},
			MarkdownDescription: "The rate-limit policy's slug. Changing it swaps the policy in place."}
	}
	if k.mcp {
		attrs["namespace"] = schema.StringAttribute{Optional: true, Computed: true,
			PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			Validators:    []validator.String{matches(namespaceRE, "lowercase, starting with a letter, letters, digits, _ or - (32 at most)")},
			MarkdownDescription: "The prefix of the server's tools on this site (`<namespace>__<tool>`), unique on the site. " +
				"Not set: AuthProxy picks one from the server's slug and keeps it."}
		attrs["enabled"] = schema.BoolAttribute{Optional: true, Computed: true, Default: booldefault.StaticBool(true),
			MarkdownDescription: "Federated on this site; `true` when not set. The server's own `enabled` applies too."}
		attrs["tool_filter_override"] = schema.SingleNestedAttribute{Optional: true,
			MarkdownDescription: "This site's tool filter, in place of the server's. Not set: the server's own applies.",
			Attributes: map[string]schema.Attribute{
				"mode": schema.StringAttribute{Required: true, Validators: []validator.String{oneOf("allow", "deny")},
					MarkdownDescription: "`allow` (only these tools) or `deny` (every tool but these)."},
				"tools": schema.ListAttribute{ElementType: types.StringType, Required: true,
					Validators:          []validator.List{eachString{rule: stringRule{desc: "a tool name", check: toolNameProblem}, max: 500, unique: true}},
					MarkdownDescription: "Bare tool names (without the namespace; an OpenAPI API's are its operationIds), 500 at most."},
			}}
		attrs["required_scope_override"] = schema.StringAttribute{Optional: true, Validators: []validator.String{trimmedText(0, 128)},
			MarkdownDescription: "The OAuth scope this site requires for the server's tools, in place of the server's; `\"\"` = none " +
				"on this site. Not set: the server's own applies."}
	}
	resp.Schema = schema.Schema{MarkdownDescription: k.summary, Attributes: attrs}
}

func (r *siteAttachmentResource) IdentitySchema(_ context.Context, _ resource.IdentitySchemaRequest, resp *resource.IdentitySchemaResponse) {
	resp.IdentitySchema = identityschema.Schema{Attributes: map[string]identityschema.Attribute{
		"organization": identityschema.StringAttribute{RequiredForImport: true},
		"site":         identityschema.StringAttribute{RequiredForImport: true},
		r.kind.keyAttr: identityschema.StringAttribute{RequiredForImport: true},
	}}
}

func (r *siteAttachmentResource) setIdentity(ctx context.Context, id *tfsdk.ResourceIdentity, org, site, key string) diag.Diagnostics {
	var diags diag.Diagnostics
	diags.Append(id.SetAttribute(ctx, path.Root("organization"), org)...)
	diags.Append(id.SetAttribute(ctx, path.Root("site"), site)...)
	diags.Append(id.SetAttribute(ctx, path.Root(r.kind.keyAttr), key)...)
	return diags
}

func (r *siteAttachmentResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if data := configureData(req, resp); data != nil {
		r.data = data
	}
}

func (r *siteAttachmentResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	planOrganization(ctx, r.data, req, resp)
}

// attachmentValues: the attributes of a plan or state (the ones a kind doesn't have stay null).
type attachmentValues struct {
	org, site, key string
	position       types.Int64
	policy         string
	namespace      types.String
	enabled        types.Bool
	filter         types.Object
	requiredScope  types.String
}

type getter interface {
	GetAttribute(context.Context, path.Path, any) diag.Diagnostics
}

func (r *siteAttachmentResource) values(ctx context.Context, src getter) (attachmentValues, diag.Diagnostics) {
	var diags diag.Diagnostics
	var org, site, key types.String
	v := attachmentValues{}
	diags.Append(src.GetAttribute(ctx, path.Root("organization"), &org)...)
	diags.Append(src.GetAttribute(ctx, path.Root("site"), &site)...)
	diags.Append(src.GetAttribute(ctx, path.Root(r.kind.keyAttr), &key)...)
	v.org, v.site, v.key = org.ValueString(), site.ValueString(), key.ValueString()
	if r.kind.position {
		diags.Append(src.GetAttribute(ctx, path.Root("position"), &v.position)...)
	}
	if r.kind.policy {
		var p types.String
		diags.Append(src.GetAttribute(ctx, path.Root("policy"), &p)...)
		v.policy = p.ValueString()
	}
	if r.kind.mcp {
		diags.Append(src.GetAttribute(ctx, path.Root("namespace"), &v.namespace)...)
		diags.Append(src.GetAttribute(ctx, path.Root("enabled"), &v.enabled)...)
		diags.Append(src.GetAttribute(ctx, path.Root("tool_filter_override"), &v.filter)...)
		diags.Append(src.GetAttribute(ctx, path.Root("required_scope_override"), &v.requiredScope)...)
	}
	return v, diags
}

// body: the attach input. Every setting the configuration manages is sent (attach keeps an omitted one): the
// overrides as null when not set, so removing one from the configuration clears it.
func (r *siteAttachmentResource) body(ctx context.Context, v attachmentValues, configured types.Int64) map[string]any {
	b := map[string]any{r.kind.keyInput: v.key}
	// The position only when the configuration sets it: an unset one is the current place, and re-sending it on an
	// unrelated change would undo a move made since.
	if r.kind.position && !configured.IsNull() && !configured.IsUnknown() {
		b["position"] = configured.ValueInt64()
	}
	if r.kind.policy {
		b["policy"] = v.policy
	}
	if r.kind.mcp {
		if !v.namespace.IsNull() && !v.namespace.IsUnknown() {
			b["namespace"] = v.namespace.ValueString()
		}
		b["enabled"] = v.enabled.ValueBool()
		b["toolFilterOverride"] = nil
		if !v.filter.IsNull() {
			mode, _ := v.filter.Attributes()["mode"].(types.String)
			tools := listStrings(v.filter.Attributes()["tools"].(types.List))
			b["toolFilterOverride"] = map[string]any{"mode": mode.ValueString(), "tools": tools}
		}
		b["requiredScopeOverride"] = nil
		if !v.requiredScope.IsNull() {
			b["requiredScopeOverride"] = v.requiredScope.ValueString()
		}
	}
	return b
}

// setFromSite writes what AuthProxy holds into a state; `position` only when readPosition (after an attach, a
// configured position stays as planned: a sibling's attach in the same apply may shift it, and the next refresh reads it).
func (r *siteAttachmentResource) setFromSite(ctx context.Context, st *tfsdk.State, s attachmentState, readPosition bool) diag.Diagnostics {
	var diags diag.Diagnostics
	if r.kind.position && readPosition {
		diags.Append(st.SetAttribute(ctx, path.Root("position"), s.position)...)
	}
	if r.kind.policy {
		diags.Append(st.SetAttribute(ctx, path.Root("policy"), s.policy)...)
	}
	if r.kind.mcp {
		diags.Append(st.SetAttribute(ctx, path.Root("namespace"), s.namespace)...)
		diags.Append(st.SetAttribute(ctx, path.Root("enabled"), s.enabled)...)
		filter := types.ObjectNull(toolFilterAttrTypes)
		if s.filter != nil {
			tools := s.filter.Tools
			if tools == nil {
				tools = []string{}
			}
			filter = types.ObjectValueMust(toolFilterAttrTypes, map[string]attr.Value{
				"mode": types.StringValue(s.filter.Mode), "tools": stringList(tools)})
		}
		diags.Append(st.SetAttribute(ctx, path.Root("tool_filter_override"), filter)...)
		scope := types.StringNull()
		if s.requiredScope != nil {
			scope = types.StringValue(*s.requiredScope)
		}
		diags.Append(st.SetAttribute(ctx, path.Root("required_scope_override"), scope)...)
	}
	return diags
}

// orgProbe: the list goneOrError reads to tell a missing site from an organization out of sight. Not `sites`:
// sites_list answers 200 with no sites for an organization the sign-in can't see; the entity lists answer 404.
const orgProbe = "access-policies"

func (r *siteAttachmentResource) action(org, site, verb string) string {
	return client.Path(append(append([]string{"api", org, "sites", site}, strings.Split(r.kind.segment, "/")...), verb)...)
}

func (r *siteAttachmentResource) attach(ctx context.Context, plan *tfsdk.Plan, config *tfsdk.Config, st *tfsdk.State, diags *diag.Diagnostics, what string) {
	v, d := r.values(ctx, plan)
	if diags.Append(d...); diags.HasError() {
		return
	}
	configured := types.Int64Null()
	if r.kind.position {
		diags.Append(config.GetAttribute(ctx, path.Root("position"), &configured)...)
	}
	var out siteEnvelope
	if err := r.data.client.Do(ctx, http.MethodPost, r.action(v.org, v.site, "attach"), nil, r.body(ctx, v, configured), &out); err != nil {
		addError(diags, "Could not "+what+" the attachment", err)
		return
	}
	found := r.kind.find(out.Site, v.key)
	if !found.found {
		diags.AddError("Could not "+what+" the attachment", fmt.Sprintf("AuthProxy answered without %q on site %q.", v.key, v.site))
		return
	}
	// The plan's values, then what AuthProxy assigned (the namespace) or normalised; the position stays as planned (a
	// later attach of a sibling may shift it: the next refresh reads it).
	st.Raw = plan.Raw.Copy()
	diags.Append(st.SetAttribute(ctx, path.Root("id"), v.org+"/"+v.site+"/"+v.key)...)
	// The position: as planned when known (configured, or the current place kept from state); read when the plan
	// left it unknown (a new attachment without one).
	diags.Append(r.setFromSite(ctx, st, found, v.position.IsUnknown())...)
}

func (r *siteAttachmentResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	r.attach(ctx, &req.Plan, &req.Config, &resp.State, &resp.Diagnostics, "create")
	if resp.Diagnostics.HasError() {
		return
	}
	v, _ := r.values(ctx, req.Plan)
	resp.Diagnostics.Append(r.setIdentity(ctx, resp.Identity, v.org, v.site, v.key)...)
}

func (r *siteAttachmentResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	r.attach(ctx, &req.Plan, &req.Config, &resp.State, &resp.Diagnostics, "update")
	if resp.Diagnostics.HasError() {
		return
	}
	v, _ := r.values(ctx, req.Plan)
	resp.Diagnostics.Append(r.setIdentity(ctx, resp.Identity, v.org, v.site, v.key)...)
}

func (r *siteAttachmentResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	v, d := r.values(ctx, req.State)
	if resp.Diagnostics.Append(d...); resp.Diagnostics.HasError() {
		return
	}
	var out siteEnvelope
	err := r.data.client.Do(ctx, http.MethodGet, client.Path("api", v.org, "sites", v.site), nil, nil, &out)
	if client.IsNotFound(err) {
		if orgErr := goneOrError(ctx, r.data.client, v.org, orgProbe, err); orgErr != nil {
			addError(&resp.Diagnostics, "Could not read the attachment", orgErr)
			return
		}
		resp.State.RemoveResource(ctx) // the site is gone, and its attachments with it
		return
	}
	if err != nil {
		addError(&resp.Diagnostics, "Could not read the attachment", err)
		return
	}
	found := r.kind.find(out.Site, v.key)
	if !found.found {
		resp.State.RemoveResource(ctx)
		return
	}
	resp.Diagnostics.Append(r.setFromSite(ctx, &resp.State, found, true)...)
	resp.Diagnostics.Append(r.setIdentity(ctx, resp.Identity, v.org, v.site, v.key)...)
}

func (r *siteAttachmentResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	v, d := r.values(ctx, req.State)
	if resp.Diagnostics.Append(d...); resp.Diagnostics.HasError() {
		return
	}
	err := r.data.client.Do(ctx, http.MethodPost, r.action(v.org, v.site, "detach"), nil, map[string]any{r.kind.keyInput: v.key}, nil)
	var apiErr *client.APIError
	switch {
	case err == nil:
	case client.IsNotFound(err):
		// The site (or the entity) is gone, so the attachment is too; unless the organization is out of sight.
		if orgErr := goneOrError(ctx, r.data.client, v.org, orgProbe, err); orgErr != nil {
			addError(&resp.Diagnostics, "Could not delete the attachment", orgErr)
		}
	case errors.As(err, &apiErr) && apiErr.Code == "last_identity_provider":
		resp.Diagnostics.AddWarning("The identity provider stays on the site",
			fmt.Sprintf("AuthProxy keeps the last identity provider of web site %q (nobody could sign in without one), so %q "+
				"stays attached and is only removed from Terraform's state. It goes with the site, or attach another provider "+
				"and detach it.", v.site, v.key))
	default:
		addError(&resp.Diagnostics, "Could not delete the attachment", err)
	}
}

func (r *siteAttachmentResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	var org, site, key string
	if req.ID != "" {
		parts := strings.Split(req.ID, "/")
		if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
			resp.Diagnostics.AddError("Invalid import id", fmt.Sprintf("Expected <organization>/<site>/<%s>, got %q.", r.kind.keyAttr, req.ID))
			return
		}
		org, site, key = parts[0], parts[1], parts[2]
	} else {
		var o, s, k types.String
		resp.Diagnostics.Append(req.Identity.GetAttribute(ctx, path.Root("organization"), &o)...)
		resp.Diagnostics.Append(req.Identity.GetAttribute(ctx, path.Root("site"), &s)...)
		resp.Diagnostics.Append(req.Identity.GetAttribute(ctx, path.Root(r.kind.keyAttr), &k)...)
		if resp.Diagnostics.HasError() {
			return
		}
		org, site, key = o.ValueString(), s.ValueString(), k.ValueString()
	}
	if !slugRE.MatchString(org) || !slugRE.MatchString(site) {
		resp.Diagnostics.AddError("Invalid import id", fmt.Sprintf("%q and %q must be slugs.", org, site))
		return
	}
	if msg := r.kind.keyRule.check(key); msg != "" {
		resp.Diagnostics.AddError("Invalid import id", fmt.Sprintf("%s %q %s.", r.kind.keyAttr, key, msg))
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("organization"), org)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("site"), site)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root(r.kind.keyAttr), key)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), org+"/"+site+"/"+key)...)
	resp.Diagnostics.Append(r.setIdentity(ctx, resp.Identity, org, site, key)...)
}
