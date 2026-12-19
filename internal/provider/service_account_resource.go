package provider

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/identityschema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/getauthproxy/terraform-provider-authproxy/internal/client"
)

// authproxy_service_account: the registry's service_accounts_create / _get / _update / _delete (x-resources
// `service_account`, key `sa`). Tokens and workload identities are not managed here (ADR-067 §6, §7).

const defaultServiceAccountScopes = "mcp:use"

type serviceAccountResource struct{ data *providerData }

func newServiceAccountResource() resource.Resource { return &serviceAccountResource{} }

var (
	_ resource.ResourceWithConfigure   = (*serviceAccountResource)(nil)
	_ resource.ResourceWithImportState = (*serviceAccountResource)(nil)
	_ resource.ResourceWithIdentity    = (*serviceAccountResource)(nil)
	_ resource.ResourceWithModifyPlan  = (*serviceAccountResource)(nil)
)

type serviceAccountModel struct {
	ID               types.String `tfsdk:"id"`
	Organization     types.String `tfsdk:"organization"`
	Slug             types.String `tfsdk:"slug"`
	Name             types.String `tfsdk:"name"`
	Description      types.String `tfsdk:"description"`
	Scopes           types.String `tfsdk:"scopes"`
	RateLimitPolicy  types.String `tfsdk:"rate_limit_policy"`
	ServiceAccountID types.String `tfsdk:"service_account_id"`
}

type entityIdentityModel struct {
	Organization types.String `tfsdk:"organization"`
	Slug         types.String `tfsdk:"slug"`
}

// serviceAccountView is the part of the API's view the resource reads.
type serviceAccountView struct {
	ID              string  `json:"id"`
	Slug            string  `json:"slug"`
	Name            string  `json:"name"`
	Description     *string `json:"description"`
	Scopes          string  `json:"scopes"`
	RateLimitPolicy *struct {
		Slug string `json:"slug"`
	} `json:"rateLimitPolicy"`
}

type serviceAccountEnvelope struct {
	ServiceAccount serviceAccountView `json:"serviceAccount"`
}

func (r *serviceAccountResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_service_account"
}

func (r *serviceAccountResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	replace := []planmodifier.String{stringplanmodifier.RequiresReplace(), stringplanmodifier.UseStateForUnknown()}
	resp.Schema = schema.Schema{
		MarkdownDescription: "An organization service account: a machine identity whose tokens open the sites it is attached to. " +
			"Tokens are minted in the dashboard or the CLI, never by Terraform (they would sit in state).",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "`<organization>/<slug>`, also the import id.",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"organization": schema.StringAttribute{
				Optional: true,
				Computed: true,
				MarkdownDescription: "The organization's slug; the provider's `organization` when not set. Changing it, " +
					"including through the provider's `organization`, replaces the account.",
				PlanModifiers: replace,
				Validators:    []validator.String{slugValue()},
			},
			"slug": schema.StringAttribute{
				Optional:            true,
				Computed:            true,
				MarkdownDescription: "Its slug in the organization (lowercase letters, digits, hyphens); made from `name` when not set. Changing it replaces the account.",
				PlanModifiers:       replace,
				Validators:          []validator.String{slugValue()},
			},
			"name": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Display name (1-100 characters, no leading or trailing spaces).",
				Validators:          []validator.String{trimmedText(1, 100)},
			},
			"description": schema.StringAttribute{
				Optional:            true,
				Computed:            true,
				Default:             stringdefault.StaticString(""),
				MarkdownDescription: "Free text (500 characters at most, no leading or trailing spaces); empty when not set.",
				Validators:          []validator.String{trimmedText(0, 500)},
			},
			"scopes": schema.StringAttribute{
				Optional:            true,
				Computed:            true,
				Default:             stringdefault.StaticString(defaultServiceAccountScopes),
				MarkdownDescription: "Default scopes of the tokens minted under it, separated by single spaces (`mcp:use` when not set). Existing tokens keep theirs.",
				Validators:          []validator.String{scopeList()},
			},
			"rate_limit_policy": schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "Slug of its own rate-limit policy, which replaces each site's caller policy for this account.",
				Validators:          []validator.String{slugValue()},
			},
			"service_account_id": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "AuthProxy's internal id.",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
		},
	}
}

func (r *serviceAccountResource) IdentitySchema(_ context.Context, _ resource.IdentitySchemaRequest, resp *resource.IdentitySchemaResponse) {
	resp.IdentitySchema = identityschema.Schema{
		Attributes: map[string]identityschema.Attribute{
			"organization": identityschema.StringAttribute{RequiredForImport: true},
			"slug":         identityschema.StringAttribute{RequiredForImport: true},
		},
	}
}

func (r *serviceAccountResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}
	data, ok := req.ProviderData.(*providerData)
	if !ok {
		resp.Diagnostics.AddError("Unexpected provider data", fmt.Sprintf("got %T", req.ProviderData))
		return
	}
	r.data = data
}

// ModifyPlan fills `organization` from the provider when the resource doesn't set it, so a missing organization fails
// the plan, and a change of the provider's organization replaces the account (as the Google provider does for
// `project`) instead of being ignored.
func (r *serviceAccountResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() || r.data == nil {
		return
	}
	var configured types.String
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("organization"), &configured)...)
	if resp.Diagnostics.HasError() || configured.IsUnknown() || (!configured.IsNull() && configured.ValueString() != "") {
		return
	}
	if r.data.organization == "" {
		resp.Diagnostics.AddAttributeError(path.Root("organization"), "No organization",
			"Set `organization` on the resource or on the provider (or AUTHPROXY_ORGANIZATION).")
		return
	}
	resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("organization"), r.data.organization)...)
	if req.State.Raw.IsNull() {
		return
	}
	var current types.String
	resp.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root("organization"), &current)...)
	if current.ValueString() != r.data.organization {
		resp.RequiresReplace = append(resp.RequiresReplace, path.Root("organization"))
		for _, computed := range []string{"id", "service_account_id"} {
			resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root(computed), types.StringUnknown())...)
		}
	}
}

// goneOrError decides what a 404 on one account means. AuthProxy answers 404 both for a missing account and for an
// organization the sign-in can't see (another environment or profile, a removed membership): only the first is "gone".
func (r *serviceAccountResource) goneOrError(ctx context.Context, org string, notFound error) error {
	err := r.data.client.Do(ctx, http.MethodGet, client.Path("api", org, "service-accounts"), nil, nil, nil)
	if err == nil {
		return nil
	}
	if client.IsNotFound(err) {
		return fmt.Errorf("AuthProxy can't find the organization %q for this sign-in (wrong environment or profile, or "+
			"you are no longer a member): %w. Nothing was changed in state", org, notFound)
	}
	return err
}

// createBody is service_accounts_create's input.
func (m *serviceAccountModel) createBody() map[string]any {
	b := map[string]any{
		"name":   m.Name.ValueString(),
		"scopes": m.Scopes.ValueString(),
	}
	if s := m.Slug.ValueString(); !m.Slug.IsUnknown() && s != "" {
		b["slug"] = s
	}
	if d := m.Description.ValueString(); d != "" {
		b["description"] = d
	}
	return b
}

// updateBody is service_accounts_update's input: every managed field, so a field removed from the configuration goes
// back to its default (the API keeps an omitted field, ADR-067 §7).
func (m *serviceAccountModel) updateBody() map[string]any {
	b := map[string]any{
		"name":        m.Name.ValueString(),
		"description": m.Description.ValueString(),
		"scopes":      m.Scopes.ValueString(),
	}
	if m.RateLimitPolicy.IsNull() || m.RateLimitPolicy.ValueString() == "" {
		b["rateLimitPolicy"] = nil
	} else {
		b["rateLimitPolicy"] = m.RateLimitPolicy.ValueString()
	}
	return b
}

// fromView copies the API's view into the model.
func (m *serviceAccountModel) fromView(org string, v serviceAccountView) {
	m.Organization = types.StringValue(org)
	m.Slug = types.StringValue(v.Slug)
	m.ID = types.StringValue(org + "/" + v.Slug)
	m.ServiceAccountID = types.StringValue(v.ID)
	m.Name = types.StringValue(v.Name)
	if v.Description != nil {
		m.Description = types.StringValue(*v.Description)
	} else {
		m.Description = types.StringValue("")
	}
	m.Scopes = types.StringValue(v.Scopes)
	if v.RateLimitPolicy != nil {
		m.RateLimitPolicy = types.StringValue(v.RateLimitPolicy.Slug)
	} else {
		m.RateLimitPolicy = types.StringNull()
	}
}

func (r *serviceAccountResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan serviceAccountModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	org := plan.Organization.ValueString()
	var out serviceAccountEnvelope
	if err := r.data.client.Do(ctx, http.MethodPost, client.Path("api", org, "service-accounts"), nil, plan.createBody(), &out); err != nil {
		addError(&resp.Diagnostics, "Could not create the service account", err)
		return
	}
	// The create takes no rate-limit policy: set it with the update when configured.
	if !plan.RateLimitPolicy.IsNull() && plan.RateLimitPolicy.ValueString() != "" {
		if err := r.data.client.Do(ctx, http.MethodPatch, client.Path("api", org, "service-accounts", out.ServiceAccount.Slug), nil, plan.updateBody(), &out); err != nil {
			addError(&resp.Diagnostics, "Created the service account, but could not set its rate-limit policy", err)
			// The account exists: it goes into state, and the error taints it, so the next apply replaces it.
		}
	}
	plan.fromView(org, out.ServiceAccount)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
	resp.Diagnostics.Append(resp.Identity.Set(ctx, entityIdentityModel{
		Organization: types.StringValue(org), Slug: types.StringValue(out.ServiceAccount.Slug),
	})...)
}

func (r *serviceAccountResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state serviceAccountModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	org, slug := state.Organization.ValueString(), state.Slug.ValueString()
	var out serviceAccountEnvelope
	err := r.data.client.Do(ctx, http.MethodGet, client.Path("api", org, "service-accounts", slug), nil, nil, &out)
	if client.IsNotFound(err) {
		if orgErr := r.goneOrError(ctx, org, err); orgErr != nil {
			addError(&resp.Diagnostics, "Could not read the service account", orgErr)
			return
		}
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		addError(&resp.Diagnostics, "Could not read the service account", err)
		return
	}
	state.fromView(org, out.ServiceAccount)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
	resp.Diagnostics.Append(resp.Identity.Set(ctx, entityIdentityModel{
		Organization: types.StringValue(org), Slug: types.StringValue(out.ServiceAccount.Slug),
	})...)
}

func (r *serviceAccountResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan serviceAccountModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	org, slug := plan.Organization.ValueString(), plan.Slug.ValueString()
	var out serviceAccountEnvelope
	if err := r.data.client.Do(ctx, http.MethodPatch, client.Path("api", org, "service-accounts", slug), nil, plan.updateBody(), &out); err != nil {
		addError(&resp.Diagnostics, "Could not update the service account", err)
		return
	}
	plan.fromView(org, out.ServiceAccount)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
	resp.Diagnostics.Append(resp.Identity.Set(ctx, entityIdentityModel{
		Organization: types.StringValue(org), Slug: types.StringValue(slug),
	})...)
}

func (r *serviceAccountResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state serviceAccountModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	org, slug := state.Organization.ValueString(), state.Slug.ValueString()
	// ADR-059 §4.1: the delete's `confirm` names the target again (the slug).
	err := r.data.client.Do(ctx, http.MethodDelete, client.Path("api", org, "service-accounts", slug), url.Values{"confirm": {slug}}, nil, nil)
	if client.IsNotFound(err) {
		// Already gone counts as deleted, but only when the organization itself is visible to this sign-in.
		err = r.goneOrError(ctx, org, err)
	}
	if err != nil {
		addError(&resp.Diagnostics, "Could not delete the service account", err)
	}
}

// ImportState takes `<organization>/<slug>` or an identity block.
func (r *serviceAccountResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	var org, slug string
	if req.ID != "" {
		parts := strings.Split(req.ID, "/")
		if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
			resp.Diagnostics.AddError("Invalid import id", fmt.Sprintf("Expected <organization>/<slug>, got %q.", req.ID))
			return
		}
		org, slug = parts[0], parts[1]
	} else {
		var id entityIdentityModel
		resp.Diagnostics.Append(req.Identity.Get(ctx, &id)...)
		if resp.Diagnostics.HasError() {
			return
		}
		org, slug = id.Organization.ValueString(), id.Slug.ValueString()
	}
	if !slugRE.MatchString(org) || !slugRE.MatchString(slug) {
		resp.Diagnostics.AddError("Invalid import id", fmt.Sprintf("%q and %q must be slugs.", org, slug))
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("organization"), org)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("slug"), slug)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), org+"/"+slug)...)
	resp.Diagnostics.Append(resp.Identity.Set(ctx, entityIdentityModel{
		Organization: types.StringValue(org), Slug: types.StringValue(slug),
	})...)
}
