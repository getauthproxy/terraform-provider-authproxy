package provider

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/identityschema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/boolplanmodifier"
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
// update operation: attach is idempotent and re-sends the attachment's settings (policy, MCP namespace and overrides),
// so a change of those is an in-place re-attach; a change of the site or the key replaces it. An attachment removed
// outside Terraform is missing from the site on refresh, so the next plan re-creates it.
//
// No `position` (ADR-067 §16 "Attachment order"): the order of identity providers, access policies and MCP servers is
// display only (it never changes an access verdict), and one resource per attachment can't converge on an order it
// can't see whole. A new attachment goes last, an existing one keeps its place, and a reorder in the dashboard is no
// change for Terraform.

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
	policy    bool   // a rate-limit policy slug, re-attached in place (the scope / tool names the attachment)
	mcp       bool   // namespace, enabled and the per-site overrides of sites_attach_mcp_server
	summary   string
	endsWith  string // what a detach ends for good, for the kinds where attaching again doesn't bring it back
}

var attachmentKinds = []attachmentKind{
	{typeName: "site_identity_provider", segment: "identity-providers", keyAttr: "identity_provider", keyInput: "identityProvider",
		keyRule: slugValue(), keyDoc: "The identity provider's slug: a built-in (`google`, `github`, `microsoft`) or the organization's own.",
		siteField: "identityProviders", endsWith: "the sessions and tokens of everyone who signed in with it there",
		summary: "Offers an identity provider on a site's sign-in page. A web site keeps at least one: detaching the last one is " +
			"refused by AuthProxy, so destroying it only removes it from state (with a warning) and it stays until the site goes. " +
			"A new site already has the built-ins it was created with: attaching one of those adopts it."},
	{typeName: "site_access_policy", segment: "access-policies", keyAttr: "access_policy", keyInput: "accessPolicy",
		keyRule: slugValue(), keyDoc: "The access policy's slug.", siteField: "accessPolicies",
		summary: "Attaches an access policy to a site. A matching allow policy admits, a matching deny policy refuses, and deny wins; " +
			"with no allow policy attached, nobody gets in."},
	{typeName: "site_service_account", segment: "service-accounts", keyAttr: "service_account", keyInput: "serviceAccount",
		keyRule: slugValue(), keyDoc: "The service account's slug.", siteField: "serviceAccounts", endsWith: "the tokens it got there by token exchange",
		summary: "Lets a service account's tokens work on an MCP or API site. Detaching it revokes the tokens it got there by token exchange."},
	{typeName: "site_mcp_server", segment: "mcp-servers", keyAttr: "mcp_server", keyInput: "mcpServer",
		keyRule: slugValue(), keyDoc: "The MCP server's (or REST API's) slug.", siteField: "mcpServers", mcp: true,
		summary: "Federates an MCP server or REST API on an MCP site, under a namespace, with optional per-site overrides."},
	{typeName: "site_registered_client", segment: "registered-clients", keyAttr: "registered_client", keyInput: "registeredClient",
		keyRule: slugValue(), keyDoc: "The registered client's slug.", siteField: "registeredClients", endsWith: "its tokens there",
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
	_ resource.ResourceWithConfigure      = (*siteAttachmentResource)(nil)
	_ resource.ResourceWithImportState    = (*siteAttachmentResource)(nil)
	_ resource.ResourceWithIdentity       = (*siteAttachmentResource)(nil)
	_ resource.ResourceWithModifyPlan     = (*siteAttachmentResource)(nil)
	_ resource.ResourceWithValidateConfig = (*siteAttachmentResource)(nil)
)

// attachmentState: what one attachment looks like on the site (found = it is there).
type attachmentState struct {
	found         bool
	tooOld        bool   // the site view lacks a field this provider reads (a dashboard older than the provider)
	unknownRule   string // a tool-rule field this provider doesn't know (a dashboard newer than the provider)
	policy        string
	namespace     string
	enabled       bool
	filter        *toolFilterView
	requiredScope *string
	toolRules     []toolRuleView
	rulesRevision string // sent back with a write of the tool rules
	toolGuard     string
	events        bool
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
		ToolRules             []toolRuleView  `json:"toolRules"`
		ToolRulesRevision     string          `json:"toolRulesRevision"`
		ToolGuard             string          `json:"toolGuard"`
		Events                bool            `json:"events"`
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
		for _, e := range list {
			if e.Slug == key {
				return attachmentState{found: true}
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
		for _, e := range v.MCPServers {
			if e.Slug == key {
				if e.AttachmentEnabled == nil {
					// `enabled` is the effective switch (the server's too): never read it as the attachment's.
					return attachmentState{found: true, tooOld: true}
				}
				if f := unknownToolRuleField(e.ToolRules); f != "" {
					return attachmentState{found: true, unknownRule: f}
				}
				return attachmentState{found: true, namespace: e.Namespace,
					enabled: *e.AttachmentEnabled, filter: e.ToolFilterOverride, requiredScope: e.RequiredScopeOverride,
					toolRules: e.ToolRules, rulesRevision: e.ToolRulesRevision,
					toolGuard: e.ToolGuard, events: e.Events}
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
			MarkdownDescription: "The site's slug. Changing it replaces the attachment."},
		k.keyAttr: schema.StringAttribute{Required: true, PlanModifiers: replace, Validators: []validator.String{k.keyRule},
			MarkdownDescription: k.keyDoc + " Changing it replaces the attachment."},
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
		attrs["tool_rules"] = toolRulesSchema()
		attrs["tool_guard"] = schema.StringAttribute{Optional: true, Computed: true,
			PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			Validators:    []validator.String{oneOf("off", "watch", "hold")},
			MarkdownDescription: "The tool change guard: `off`, `watch` (record what the server changes in its tools, and serve it) or " +
				"`hold` (serve only approved definitions; a person approves changes in the dashboard). For MCP servers that aren't " +
				"called with each user's own credential. Not set: left as it is in AuthProxy (`off` on a new attachment)."}
		attrs["events"] = schema.BoolAttribute{Optional: true, Computed: true,
			PlanModifiers: []planmodifier.Bool{boolplanmodifier.UseStateForUnknown()},
			MarkdownDescription: "Whether callers may subscribe to this server's events. Unless the server is called with each user's " +
				"own credential, everyone who may use it here gets every event its credential can see: narrow it with a tool rule " +
				"of kind `event`. Not set: left as it is in AuthProxy (`false` on a new attachment)."}
		attrs["required_scope_override"] = schema.StringAttribute{Optional: true, Validators: []validator.String{trimmedText(0, 128)},
			MarkdownDescription: "The OAuth scope this site requires for the server's tools, in place of the server's; `\"\"` = none " +
				"on this site. Not set: the server's own applies."}
	}
	resp.Schema = schema.Schema{MarkdownDescription: k.summary, Attributes: attrs}
}

func (r *siteAttachmentResource) IdentitySchema(_ context.Context, _ resource.IdentitySchemaRequest, resp *resource.IdentitySchemaResponse) {
	resp.IdentitySchema = identityschema.Schema{Attributes: map[string]identityschema.Attribute{
		"organization": identityschema.StringAttribute{RequiredForImport: true, Description: "The organization's slug."},
		"site":         identityschema.StringAttribute{RequiredForImport: true, Description: "The site's slug."},
		r.kind.keyAttr: identityschema.StringAttribute{RequiredForImport: true, Description: r.kind.keyDoc},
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

func (r *siteAttachmentResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	if !r.kind.mcp {
		return
	}
	var rules types.List
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("tool_rules"), &rules)...)
	validateToolRules(rules, &resp.Diagnostics)
}

func (r *siteAttachmentResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	planOrganization(ctx, r.data, req, resp)
	if r.kind.mcp && !req.State.Raw.IsNull() && !req.Plan.Raw.IsNull() {
		// Tool rules AuthProxy holds that this plan removes (an unset tool_rules clears them, typically after an import).
		var held, planned types.List
		resp.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root("tool_rules"), &held)...)
		resp.Diagnostics.Append(req.Plan.GetAttribute(ctx, path.Root("tool_rules"), &planned)...)
		removes := "removes"
		if planned.IsUnknown() {
			removes = "may remove (the new rules are known only after the apply)"
		}
		{
			if gone := removedRules(toolRulesBody(held), toolRulesBody(planned), func(toolRule) bool { return true },
				func(toolRule) string { return "" }); len(gone) > 0 {
				resp.Diagnostics.AddAttributeWarning(path.Root("tool_rules"), "Tool rules will be removed",
					fmt.Sprintf("This plan %s %d of the tool rules AuthProxy holds for this server on this site: the tools "+
						"they covered lose that restriction. tool_rules not set means none; add them to the configuration to keep them.", removes, len(gone)))
			}
			if gone := removedRules(toolRulesBody(held), toolRulesBody(planned), func(r toolRule) bool { return r.Confirm != "" },
				func(toolRule) string { return "" }); len(gone) > 0 {
				resp.Diagnostics.AddAttributeWarning(path.Root("tool_rules"), "People may no longer be asked to confirm tool calls",
					fmt.Sprintf("This plan %s or changes %d rule(s) with confirm = \"caller\": tools they covered and no other such "+
						"rule covers will run without anybody confirming the call.", removes, len(gone)))
			}
		}
	}
	if r.kind.endsWith != "" && !resp.Diagnostics.HasError() {
		r.planDetachToAttach(ctx, req, resp)
	}
	if r.kind.typeName != "site_identity_provider" || req.State.Raw.IsNull() || req.Plan.Raw.IsNull() {
		return
	}
	// A replacement detaches first (unless create_before_destroy): AuthProxy refuses to detach a web site's last
	// provider, so a site with only this one would end up offering both.
	var site, key, oldSite, oldKey types.String
	resp.Diagnostics.Append(req.Plan.GetAttribute(ctx, path.Root("site"), &site)...)
	resp.Diagnostics.Append(req.Plan.GetAttribute(ctx, path.Root("identity_provider"), &key)...)
	resp.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root("site"), &oldSite)...)
	resp.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root("identity_provider"), &oldKey)...)
	if !site.Equal(oldSite) || !key.Equal(oldKey) {
		resp.Diagnostics.AddWarning("Replacing a site's identity provider",
			fmt.Sprintf("If %q is the only identity provider of web site %q, AuthProxy refuses to detach it before another "+
				"one is attached: it stays on the site, beside the new one. Add `lifecycle { create_before_destroy = true }` "+
				"to this resource to attach the new provider first. People who signed in with it there may have to sign in again, "+
				"also when a value known only after the apply turns out to be the same.", oldKey.ValueString(), oldSite.ValueString()))
	}
}

// siteLocks serialises this provider's attaches and detaches per site: an AuthProxy older than the race-safe attach /
// detach (the last-identity-provider guard) checks then writes, and Terraform applies resources in parallel.
var siteLocks sync.Map // "<org>/<site>" → *sync.Mutex

func lockSite(org, site string) func() {
	m, _ := siteLocks.LoadOrStore(org+"/"+site, &sync.Mutex{})
	mu := m.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

// attachedThisRun: the attachments this provider process created. A destroy of an instance with the same key, in the
// same apply, is the old half of a create_before_destroy replacement (`-replace`, a taint) or a move to a new address
// without a `moved` block: the new instance owns the attachment now, so the old one doesn't detach it (a built-in
// identity provider would otherwise be adopted, then detached).
var attachedThisRun sync.Map // "<type>|<org>/<site>/<key>" → struct{}

func (r *siteAttachmentResource) runKey(org, site, key string) string {
	return r.kind.typeName + "|" + org + "/" + site + "/" + key
}

// guardrailsKept: the guardrails of the MCP servers this provider process detached. AuthProxy stores them with the attachment,
// so a replacement (`-replace`, a taint) would attach the server again without them, and a guardrails resource, which sees
// no change of its own, would only notice at the next plan. The create of the same attachment gives them back before the
// server serves.
var guardrailsKept sync.Map // "<org>/<site>/<key>" → []map[string]any

func (r *siteAttachmentResource) keepGuardrails(ctx context.Context, v attachmentValues) error {
	var held struct {
		Guardrails []map[string]any `json:"guardrails"`
	}
	err := r.data.client.Do(ctx, http.MethodGet, r.action(v.org, v.site, "guardrails"), url.Values{"mcpServer": {v.key}}, nil, &held)
	if client.IsNotFound(err) {
		return nil
	}
	for _, g := range held.Guardrails {
		delete(g, "id") // AuthProxy names them anew
		delete(g, "last7Days")
	}
	if err == nil && len(held.Guardrails) > 0 {
		guardrailsKept.Store(v.org+"/"+v.site+"/"+v.key, held.Guardrails)
	}
	return err
}

func (r *siteAttachmentResource) keptGuardrails(v attachmentValues) []map[string]any {
	kept, _ := guardrailsKept.LoadAndDelete(v.org + "/" + v.site + "/" + v.key)
	list, _ := kept.([]map[string]any)
	return list
}

// attachmentsSeen: what this provider process saw of each attachment while it planned: held by a resource in the state, created
// by one, leaving (its resource is destroyed or takes another key) or staying. One that leaves and also stays or comes would be
// detached and attached again, or detached under a resource that keeps it: a resource renamed without a `moved` block or with an
// `import` block, a shifted `count`, `-replace`, a taint. Terraform chooses the order of a plan's calls and of its changes, so
// each call checks against the others so far. Not seen: another provider alias (its own process), a key known only after the
// apply, a taint with -refresh=false.
type attachmentSeen struct{ held, created, leaving, staying bool }

var (
	attachmentsMu   sync.Mutex
	attachmentsSeen = map[string]*attachmentSeen{}
)

// see records something about an attachment, and says whether the plan takes it away and has it too.
func see(key string, record func(*attachmentSeen)) bool {
	attachmentsMu.Lock()
	defer attachmentsMu.Unlock()
	a := attachmentsSeen[key]
	if a == nil {
		a = &attachmentSeen{}
		attachmentsSeen[key] = a
	}
	record(a)
	return (a.created && a.held) || (a.leaving && (a.created || a.staying))
}

// keyOf: the attachment's key for attachmentsSeen; "" while a part of it isn't known.
func (r *siteAttachmentResource) keyOf(ctx context.Context, src getter, diags *diag.Diagnostics) (string, string, string) {
	var org, site, key types.String
	diags.Append(src.GetAttribute(ctx, path.Root("organization"), &org)...)
	diags.Append(src.GetAttribute(ctx, path.Root("site"), &site)...)
	diags.Append(src.GetAttribute(ctx, path.Root(r.kind.keyAttr), &key)...)
	if !known(org) || !known(site) || !known(key) {
		return "", "", ""
	}
	return r.runKey(org.ValueString(), site.ValueString(), key.ValueString()), site.ValueString(), key.ValueString()
}

// planDetachToAttach: refuses a plan that detaches an identity provider and has it attached too, since a detach can end for good
// what people signed in to with it; for a service account or a registered client, whose tokens end, it warns.
func (r *siteAttachmentResource) planDetachToAttach(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	var before, after, site, key string
	if !req.State.Raw.IsNull() {
		before, site, key = r.keyOf(ctx, req.State, &resp.Diagnostics)
	}
	if !req.Plan.Raw.IsNull() {
		var s, k string
		if after, s, k = r.keyOf(ctx, resp.Plan, &resp.Diagnostics); before == "" {
			site, key = s, k
		}
	}
	both := false
	switch {
	case before == "" && after == "":
		return
	case req.State.Raw.IsNull():
		both = see(after, func(a *attachmentSeen) { a.created = true })
	case before == after:
		both = see(before, func(a *attachmentSeen) { a.held, a.staying = true, true })
	default: // destroyed, or replaced by another one, which is planned as a create next
		both = see(before, func(a *attachmentSeen) { a.held, a.leaving = true, true })
	}
	if !both {
		return
	}
	what := fmt.Sprintf("%q is attached to site %q by a resource in the state, and this plan takes it away there and attaches or keeps "+
		"it with another resource or a new instance. The detach can end for good %s. "+
		"For a renamed resource or a changed for_each key, add a `moved` block. For a second resource or an `import` block for the same "+
		"attachment, drop the old one with `terraform state rm`. For a list with count, change to for_each, with a `moved` block "+
		"from each index to its key. Don't use -replace or replace_triggered_by on it, and undo a taint with `terraform untaint`. "+
		"For `terraform destroy`, add -refresh=false. If it really has to go and come back, take it out in one apply and add it "+
		"in the next.", key, site, r.kind.endsWith)
	if r.kind.typeName == "site_identity_provider" {
		resp.Diagnostics.AddError("This plan would detach and attach the same identity provider", what)
		return
	}
	resp.Diagnostics.AddWarning("This plan detaches and attaches the same thing", what)
}

const errTooOld = "The site view has no attachmentEnabled for MCP servers: the AuthProxy dashboard is older than this provider " +
	"(it needs the dashboard of 2026-12-19 or later)."

// readSite: the site view (a 404 is returned as is).
func (r *siteAttachmentResource) readSite(ctx context.Context, org, site string) (siteAttachmentsView, error) {
	var out siteEnvelope
	err := r.data.client.Do(ctx, http.MethodGet, client.Path("api", org, "sites", site), nil, nil, &out)
	return out.Site, err
}

// attachmentValues: the attributes of a plan or state (the ones a kind doesn't have stay null).
type attachmentValues struct {
	org, site, key string
	policy         string
	namespace      types.String
	enabled        types.Bool
	filter         types.Object
	requiredScope  types.String
	toolRules      types.List
	toolGuard      types.String
	events         types.Bool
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
		diags.Append(src.GetAttribute(ctx, path.Root("tool_rules"), &v.toolRules)...)
		diags.Append(src.GetAttribute(ctx, path.Root("tool_guard"), &v.toolGuard)...)
		diags.Append(src.GetAttribute(ctx, path.Root("events"), &v.events)...)
	}
	return v, diags
}

// body: the attach input. Every setting the configuration manages is sent (attach keeps an omitted one): the
// overrides as null when not set, so removing one from the configuration clears it.
func (r *siteAttachmentResource) body(v attachmentValues) map[string]any {
	// Never a position: a new attachment goes last, an existing one keeps its place.
	b := map[string]any{r.kind.keyInput: v.key}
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

// setFromSite writes what AuthProxy holds into a state.
func (r *siteAttachmentResource) setFromSite(ctx context.Context, st *tfsdk.State, s attachmentState) diag.Diagnostics {
	var diags diag.Diagnostics
	if r.kind.policy {
		diags.Append(st.SetAttribute(ctx, path.Root("policy"), s.policy)...)
	}
	if r.kind.mcp {
		diags.Append(st.SetAttribute(ctx, path.Root("namespace"), s.namespace)...)
		diags.Append(st.SetAttribute(ctx, path.Root("enabled"), s.enabled)...)
		diags.Append(st.SetAttribute(ctx, path.Root("tool_filter_override"), toolFilterValue(s.filter))...)
		diags.Append(st.SetAttribute(ctx, path.Root("required_scope_override"), types.StringPointerValue(s.requiredScope))...)
		var prior types.List
		diags.Append(st.GetAttribute(ctx, path.Root("tool_rules"), &prior)...)
		diags.Append(st.SetAttribute(ctx, path.Root("tool_rules"), toolRulesValue(s.toolRules, prior))...)
		diags.Append(st.SetAttribute(ctx, path.Root("tool_guard"), s.toolGuard)...)
		diags.Append(st.SetAttribute(ctx, path.Root("events"), s.events)...)
	}
	return diags
}

// orgProbe: the list goneOrError reads to tell a missing site from an organization out of sight. Not `sites`:
// sites_list answers 200 with no sites for an organization the sign-in can't see; the entity lists answer 404.
const orgProbe = "access-policies"

func (r *siteAttachmentResource) action(org, site, verb string) string {
	return client.Path(append(append([]string{"api", org, "sites", site}, strings.Split(r.kind.segment, "/")...), verb)...)
}

func (r *siteAttachmentResource) attach(ctx context.Context, plan *tfsdk.Plan, st *tfsdk.State, diags *diag.Diagnostics, what string) {
	v, d := r.values(ctx, plan)
	if diags.Append(d...); diags.HasError() {
		return
	}
	defer lockSite(v.org, v.site)()
	if what == "create" {
		// Never take over an attachment made outside Terraform: attaching again would overwrite its settings (another
		// scope's policy, MCP overrides). The built-in identity providers a new site starts with are the exception.
		current, err := r.readSite(ctx, v.org, v.site)
		if err != nil {
			addError(diags, "Could not create the attachment", err)
			return
		}
		builtIn := r.kind.typeName == "site_identity_provider" && (v.key == "google" || v.key == "github" || v.key == "microsoft")
		if r.kind.find(current, v.key).found && !builtIn {
			diags.AddError("Already attached",
				fmt.Sprintf("%q is already attached to site %q (%s). Import it to manage it with Terraform: terraform import "+
					"<address> %s/%s/%s. A `-replace` (or taint) of an attachment with create_before_destroy also lands here: "+
					"replace it without create_before_destroy.", v.key, v.site, r.kind.keyAttr, v.org, v.site, v.key))
			return
		}
	}
	var held attachmentState // what the site has before an update
	if what == "update" && (r.kind.mcp || r.kind.policy) {
		current, err := r.readSite(ctx, v.org, v.site)
		if err == nil {
			held = r.kind.find(current, v.key)
			err = r.changed(ctx, st, v, held)
		}
		if err != nil {
			addError(diags, "Could not update the attachment", err)
			return
		}
	}
	if !r.kind.mcp || v.toolRules.IsUnknown() {
		r.finishAttach(ctx, plan, st, diags, what, v, r.body(v))
		return
	}
	// Tool rules, the change guard and events (their own writes, keyed by the attachment) never lag behind an attachment that serves (#12 review R1):
	// on create the server is attached disabled, given them, then enabled; on update they go before an attach
	// that enables or widens it, and after one that disables it.
	want := canonicalToolRules(toolRulesBody(v.toolRules))
	if what == "create" {
		guardrails := r.keptGuardrails(v)
		if len(guardrails) == 0 && want == canonicalToolRules(nil) && len(r.settingWrites(v, attachmentState{toolGuard: "off"})) == 0 {
			r.finishAttach(ctx, plan, st, diags, what, v, r.body(v))
			return
		}
		first := r.body(v)
		first["enabled"] = false
		made, ok := r.attachOnce(ctx, diags, what, v, first)
		if !ok {
			return
		}
		var res toolRulesAnswer
		var err error
		if want != canonicalToolRules(nil) {
			res, err = r.writeToolRules(ctx, v, made)
		}
		if err == nil {
			err = r.writeSettings(ctx, v, made, &res.Site)
		}
		if err == nil && len(guardrails) > 0 {
			err = guardrailsError(r.data.client.Do(ctx, http.MethodPatch, r.action(v.org, v.site, "guardrails"), nil,
				map[string]any{"mcpServer": v.key, "guardrails": guardrails}, nil))
		}
		if err == nil && v.enabled.ValueBool() {
			var out siteEnvelope
			if err = r.data.client.Do(ctx, http.MethodPost, r.action(v.org, v.site, "attach"), nil, r.body(v), &out); err == nil {
				res.Site = out.Site
			}
		}
		if err != nil {
			// Not kept half-done: a tainted attachment would be detached and attached again, refused again, every apply.
			detErr := r.data.client.Do(ctx, http.MethodPost, r.action(v.org, v.site, "detach"), nil, map[string]any{r.kind.keyInput: v.key}, nil)
			if detErr != nil && !client.IsNotFound(detErr) {
				addError(diags, "Attached the MCP server (disabled), but its settings or its enabling were refused; detaching it "+
					"failed too: detach "+v.key+" from "+v.org+"/"+v.site+" in the dashboard, or import it", err)
				return
			}
			addError(diags, "Could not set the attachment's settings (the MCP server was attached disabled, then detached)", err)
			return
		}
		res.warn(diags)
		r.setState(ctx, plan, st, diags, v, r.kind.find(res.Site, v.key))
		return
	}
	sameRules := canonicalToolRules(toolRulesFromView(held.toolRules)) == want
	if sameRules && len(r.settingWrites(v, held)) == 0 {
		r.finishAttach(ctx, plan, st, diags, what, v, r.body(v))
		return
	}
	if !v.enabled.ValueBool() {
		// A disable first, then the rules.
		found, ok := r.attachOnce(ctx, diags, what, v, r.body(v))
		if !ok {
			return
		}
		var res toolRulesAnswer
		var err error
		if !sameRules {
			res, err = r.writeToolRules(ctx, v, held)
		}
		if err == nil {
			err = r.writeSettings(ctx, v, held, &res.Site)
		}
		if err != nil {
			addError(diags, "Could not update the attachment's settings (the MCP server is attached disabled)", partlyWritten{err})
			if site, readErr := r.readSite(ctx, v.org, v.site); readErr == nil {
				found = r.kind.find(site, v.key)
			}
			st.Raw = plan.Raw.Copy()
			diags.Append(st.SetAttribute(ctx, path.Root("id"), v.org+"/"+v.site+"/"+v.key)...)
			diags.Append(st.SetAttribute(ctx, path.Root("tool_rules"), types.ListNull(toolRuleObjectType))...)
			diags.Append(r.setFromSite(ctx, st, found)...)
			return
		}
		res.warn(diags)
		r.setState(ctx, plan, st, diags, v, r.kind.find(res.Site, v.key))
		return
	}
	// Events off before the rules that narrowed them go; then the rules: refused, the attachment stays as it was but for that.
	eventsOff := held.events && known(v.events) && !v.events.ValueBool()
	if eventsOff {
		off := v
		off.toolGuard = types.StringNull()
		if err := r.writeSettings(ctx, off, held, nil); err != nil {
			addError(diags, "Could not turn the server's events off (nothing else was changed)", err)
			return
		}
		held.events = false
		diags.Append(st.SetAttribute(ctx, path.Root("events"), false)...)
	}
	if !sameRules {
		res, err := r.writeToolRules(ctx, v, held)
		if err != nil {
			what := "Could not update the tool rules (nothing else was changed)"
			if eventsOff {
				what, err = "Could not update the tool rules (only the server's events were turned off)", partlyWritten{err}
			}
			addError(diags, what, err)
			return
		}
		res.warn(diags)
	}
	if err := r.writeSettings(ctx, v, held, nil); err != nil {
		if !sameRules || eventsOff {
			err = partlyWritten{err}
		}
		addError(diags, "Could not update the attachment's settings", err)
		// What passed stays in the state (the prior one here), so the next plan shows the rest.
		if site, readErr := r.readSite(ctx, v.org, v.site); readErr == nil {
			diags.Append(r.setFromSite(ctx, st, r.kind.find(site, v.key))...)
		}
		return
	}
	r.finishAttach(ctx, plan, st, diags, what, v, r.body(v))
}

// attachOnce: one attach call, checked; false when it failed (the error added).
func (r *siteAttachmentResource) attachOnce(ctx context.Context, diags *diag.Diagnostics, what string, v attachmentValues, body map[string]any) (attachmentState, bool) {
	var out siteEnvelope
	if err := r.data.client.Do(ctx, http.MethodPost, r.action(v.org, v.site, "attach"), nil, body, &out); err != nil {
		addError(diags, "Could not "+what+" the attachment", err)
		return attachmentState{}, false
	}
	found := r.kind.find(out.Site, v.key)
	if !found.found {
		diags.AddError("Could not "+what+" the attachment", fmt.Sprintf("AuthProxy answered without %q on site %q.", v.key, v.site))
		return found, false
	}
	if found.tooOld {
		diags.AddError("Could not "+what+" the attachment", errTooOld)
		return found, false
	}
	if found.unknownRule != "" {
		addError(diags, "Could not "+what+" the attachment", unknownRuleFieldError(found.unknownRule))
		return found, false
	}
	return found, true
}

// finishAttach: the attach, then the state from its answer.
func (r *siteAttachmentResource) finishAttach(ctx context.Context, plan *tfsdk.Plan, st *tfsdk.State, diags *diag.Diagnostics, what string,
	v attachmentValues, body map[string]any) {
	if found, ok := r.attachOnce(ctx, diags, what, v, body); ok {
		r.setState(ctx, plan, st, diags, v, found)
	}
}

// setState: the plan's values, then what AuthProxy assigned (the namespace) or normalised.
func (r *siteAttachmentResource) setState(ctx context.Context, plan *tfsdk.Plan, st *tfsdk.State, diags *diag.Diagnostics, v attachmentValues,
	found attachmentState) {
	st.Raw = plan.Raw.Copy()
	diags.Append(st.SetAttribute(ctx, path.Root("id"), v.org+"/"+v.site+"/"+v.key)...)
	diags.Append(r.setFromSite(ctx, st, found)...)
}

type toolRulesAnswer struct {
	Site     siteAttachmentsView `json:"site"`
	Warnings []struct {
		Path    string `json:"path"`
		Message string `json:"message"`
	} `json:"warnings"`
}

func (a toolRulesAnswer) warn(diags *diag.Diagnostics) {
	for _, w := range a.Warnings {
		diags.AddAttributeWarning(path.Root("tool_rules"), "Tool rules: "+w.Path, w.Message)
	}
}

// changed: an error when the attachment isn't what the last refresh read (it has no version in the API): removed, or with
// other settings.
func (r *siteAttachmentResource) changed(ctx context.Context, st *tfsdk.State, plan attachmentValues, held attachmentState) error {
	switch {
	case !held.found:
		return changedMeanwhile([]string{"it is no longer attached"})
	case held.tooOld:
		return errors.New(errTooOld)
	case held.unknownRule != "":
		return unknownRuleFieldError(held.unknownRule)
	}
	state, d := r.values(ctx, st)
	if d.HasError() {
		return errors.New("the attachment's state can't be read")
	}
	if r.kind.policy {
		return changedAttributes([]attributeValues{{"policy", types.StringValue(state.policy), types.StringValue(held.policy), types.StringValue(plan.policy)}})
	}
	rules := toolRulesValue(held.toolRules, state.toolRules)
	if !plan.toolRules.IsUnknown() && canonicalToolRules(toolRulesFromView(held.toolRules)) == canonicalToolRules(toolRulesBody(plan.toolRules)) {
		rules = plan.toolRules // the same rules in another spelling
	}
	return changedAttributes([]attributeValues{
		{"namespace", state.namespace, types.StringValue(held.namespace), plan.namespace},
		{"enabled", state.enabled, types.BoolValue(held.enabled), plan.enabled},
		{"tool_filter_override", state.filter, toolFilterValue(held.filter), plan.filter},
		{"required_scope_override", state.requiredScope, types.StringPointerValue(held.requiredScope), plan.requiredScope},
		{"tool_rules", state.toolRules, rules, plan.toolRules},
		{"tool_guard", state.toolGuard, types.StringValue(held.toolGuard), plan.toolGuard},
		{"events", state.events, types.BoolValue(held.events), plan.events},
	})
}

// toolFilterValue: a filter as AuthProxy holds it, as an attribute value.
func toolFilterValue(f *toolFilterView) types.Object {
	if f == nil {
		return types.ObjectNull(toolFilterAttrTypes)
	}
	tools := f.Tools
	if tools == nil {
		tools = []string{}
	}
	return types.ObjectValueMust(toolFilterAttrTypes, map[string]attr.Value{"mode": types.StringValue(f.Mode), "tools": stringList(tools)})
}

// settingWrites: the writes (path segment and body) that bring the change guard and events from what the site holds to the
// plan; a value the configuration doesn't give is left alone.
func (r *siteAttachmentResource) settingWrites(v attachmentValues, held attachmentState) []siteWrite {
	var out []siteWrite
	if known(v.toolGuard) && v.toolGuard.ValueString() != held.toolGuard {
		out = append(out, siteWrite{http.MethodPatch, "tool-guard", map[string]any{"mcpServer": v.key, "mode": v.toolGuard.ValueString()}})
	}
	if known(v.events) && v.events.ValueBool() != held.events {
		out = append(out, siteWrite{http.MethodPatch, "events", map[string]any{"mcpServer": v.key, "events": v.events.ValueBool()}})
	}
	return out
}

// writeSettings sends them; site (when not nil) gets the last answer.
func (r *siteAttachmentResource) writeSettings(ctx context.Context, v attachmentValues, held attachmentState, site *siteAttachmentsView) error {
	for _, w := range r.settingWrites(v, held) {
		var out siteEnvelope
		if err := r.data.client.Do(ctx, w.method, r.action(v.org, v.site, w.segment), nil, w.body, &out); err != nil {
			return fmt.Errorf("%s: %w", w.segment, err)
		}
		if site != nil {
			*site = out.Site
		}
	}
	return nil
}

// writeToolRules: the attachment's whole rule list (null clears it), made on what the site held. AuthProxy asks for the site's
// slug before it drops a confirmation: the plan warned about that (ModifyPlan).
func (r *siteAttachmentResource) writeToolRules(ctx context.Context, v attachmentValues, held attachmentState) (toolRulesAnswer, error) {
	var res toolRulesAnswer
	body := map[string]any{"mcpServer": v.key, "toolRules": toolRulesBody(v.toolRules)}
	if held.rulesRevision != "" {
		body["revision"] = held.rulesRevision
	}
	if len(removedRules(toolRulesFromView(held.toolRules), toolRulesBody(v.toolRules), func(r toolRule) bool { return r.Confirm != "" },
		func(toolRule) string { return "" })) > 0 {
		body["confirm"] = v.site
	}
	err := r.data.client.Do(ctx, http.MethodPatch, r.action(v.org, v.site, "tool-rules"), nil, body, &res)
	return res, err
}

func (r *siteAttachmentResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	r.attach(ctx, &req.Plan, &resp.State, &resp.Diagnostics, "create")
	if resp.Diagnostics.HasError() {
		return
	}
	v, _ := r.values(ctx, req.Plan)
	attachedThisRun.Store(r.runKey(v.org, v.site, v.key), struct{}{})
	resp.Diagnostics.Append(r.setIdentity(ctx, resp.Identity, v.org, v.site, v.key)...)
}

func (r *siteAttachmentResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	r.attach(ctx, &req.Plan, &resp.State, &resp.Diagnostics, "update")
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
	site, err := r.readSite(ctx, v.org, v.site)
	if client.IsNotFound(err) {
		if orgErr := goneOrError(ctx, r.data.client, v.org, orgProbe, err); orgErr != nil {
			addError(&resp.Diagnostics, "Could not read the attachment", orgErr)
			return
		}
		removeGone(ctx, resp, map[string]string{"organization": v.org, "site": v.site, r.kind.keyAttr: v.key}) // the site is gone, and its attachments with it
		return
	}
	if err != nil {
		addError(&resp.Diagnostics, "Could not read the attachment", err)
		return
	}
	found := r.kind.find(site, v.key)
	if !found.found {
		removeGone(ctx, resp, map[string]string{"organization": v.org, "site": v.site, r.kind.keyAttr: v.key})
		return
	}
	if found.tooOld {
		resp.Diagnostics.AddError("Could not read the attachment", errTooOld)
		return
	}
	if found.unknownRule != "" {
		addError(&resp.Diagnostics, "Could not read the attachment", unknownRuleFieldError(found.unknownRule))
		return
	}
	see(r.runKey(v.org, v.site, v.key), func(a *attachmentSeen) { a.held = true }) // a taint is planned as new, without its state
	resp.Diagnostics.Append(r.setFromSite(ctx, &resp.State, found)...)
	resp.Diagnostics.Append(r.setIdentity(ctx, resp.Identity, v.org, v.site, v.key)...)
}

func (r *siteAttachmentResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	v, d := r.values(ctx, req.State)
	if resp.Diagnostics.Append(d...); resp.Diagnostics.HasError() {
		return
	}
	if _, replaced := attachedThisRun.Load(r.runKey(v.org, v.site, v.key)); replaced {
		return // its replacement attached it in this apply and keeps it
	}
	unlock := lockSite(v.org, v.site)
	if r.kind.mcp {
		if err := r.keepGuardrails(ctx, v); err != nil {
			resp.Diagnostics.AddWarning("The server's guardrails could not be read before it was detached",
				fmt.Sprintf("Detaching %q from %q removes its guardrails there. If this apply attaches it again, check them afterwards: %s", v.key, v.site, err))
		}
	}
	err := r.data.client.Do(ctx, http.MethodPost, r.action(v.org, v.site, "detach"), nil, map[string]any{r.kind.keyInput: v.key}, nil)
	unlock()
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
				"and detach it. To replace a site's only provider, give the attachment `lifecycle { create_before_destroy = "+
				"true }` so the new one is attached first.", v.site, v.key))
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
