package provider

import (
	"context"
	"fmt"
	"net/http"
	"net/url"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/getauthproxy/terraform-provider-authproxy/internal/client"
)

// authproxy_rate_limit_policy: the registry's rate_limit_policies_create / _get / _update / _delete (x-resources
// `rate_limit_policy`, key `policy`; ADR-034, hour and week windows ADR-048). Attaching it to a site, a tool or a
// service account is done there (`authproxy_site_rate_limit_policy`, `authproxy_service_account.rate_limit_policy`).

type rateLimitPolicyResource struct{ data *providerData }

func newRateLimitPolicyResource() resource.Resource { return &rateLimitPolicyResource{} }

var (
	_ resource.ResourceWithConfigure      = (*rateLimitPolicyResource)(nil)
	_ resource.ResourceWithImportState    = (*rateLimitPolicyResource)(nil)
	_ resource.ResourceWithIdentity       = (*rateLimitPolicyResource)(nil)
	_ resource.ResourceWithModifyPlan     = (*rateLimitPolicyResource)(nil)
	_ resource.ResourceWithValidateConfig = (*rateLimitPolicyResource)(nil)
)

// rateLimitWindows: attribute, API field and upper bound (RATE_LIMIT_BOUNDS), in window order.
var rateLimitWindows = []struct {
	attr, field string
	max         int64
}{
	{"requests_per_minute", "requestsPerMinute", 100_000},
	{"requests_per_hour", "requestsPerHour", 1_000_000},
	{"requests_per_day", "requestsPerDay", 10_000_000},
	{"requests_per_week", "requestsPerWeek", 100_000_000},
	{"requests_per_month", "requestsPerMonth", 1_000_000_000},
}

type rateLimitPolicyModel struct {
	ID                types.String `tfsdk:"id"`
	Organization      types.String `tfsdk:"organization"`
	Slug              types.String `tfsdk:"slug"`
	Name              types.String `tfsdk:"name"`
	Description       types.String `tfsdk:"description"`
	RequestsPerMinute types.Int64  `tfsdk:"requests_per_minute"`
	RequestsPerHour   types.Int64  `tfsdk:"requests_per_hour"`
	RequestsPerDay    types.Int64  `tfsdk:"requests_per_day"`
	RequestsPerWeek   types.Int64  `tfsdk:"requests_per_week"`
	RequestsPerMonth  types.Int64  `tfsdk:"requests_per_month"`
	RateLimitPolicyID types.String `tfsdk:"rate_limit_policy_id"`
}

func (m *rateLimitPolicyModel) limits() []*types.Int64 {
	return []*types.Int64{&m.RequestsPerMinute, &m.RequestsPerHour, &m.RequestsPerDay, &m.RequestsPerWeek, &m.RequestsPerMonth}
}

type rateLimitPolicyView struct {
	ID                string  `json:"id"`
	Slug              string  `json:"slug"`
	UpdatedAt         *string `json:"updatedAt"`
	Name              string  `json:"name"`
	Description       *string `json:"description"`
	RequestsPerMinute *int64  `json:"requestsPerMinute"`
	RequestsPerHour   *int64  `json:"requestsPerHour"`
	RequestsPerDay    *int64  `json:"requestsPerDay"`
	RequestsPerWeek   *int64  `json:"requestsPerWeek"`
	RequestsPerMonth  *int64  `json:"requestsPerMonth"`
}

type rateLimitPolicyEnvelope struct {
	RateLimitPolicy rateLimitPolicyView `json:"rateLimitPolicy"`
}

func (r *rateLimitPolicyResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_rate_limit_policy"
}

func (r *rateLimitPolicyResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	replace := []planmodifier.String{stringplanmodifier.RequiresReplace(), stringplanmodifier.UseStateForUnknown()}
	keep := []planmodifier.String{stringplanmodifier.UseStateForUnknown()}
	attrs := map[string]schema.Attribute{
		"id": schema.StringAttribute{Computed: true, PlanModifiers: keep, MarkdownDescription: "`<organization>/<slug>`, also the import id."},
		"organization": schema.StringAttribute{Optional: true, Computed: true, PlanModifiers: replace,
			Validators:          []validator.String{slugValue()},
			MarkdownDescription: "The organization's slug; the provider's `organization` when not set. Changing it replaces the policy."},
		"slug": schema.StringAttribute{Optional: true, Computed: true, PlanModifiers: replace, Validators: []validator.String{slugValue()},
			MarkdownDescription: "Its slug in the organization; made from `name` when not set. Changing it replaces the policy."},
		"name": schema.StringAttribute{Required: true, Validators: []validator.String{trimmedText(1, 100)}, MarkdownDescription: "Name."},
		"description": schema.StringAttribute{Optional: true, Computed: true, Default: stringdefault.StaticString(""),
			Validators: []validator.String{trimmedText(0, 500)}, MarkdownDescription: "Free text; empty when not set."},
		"rate_limit_policy_id": schema.StringAttribute{Computed: true, PlanModifiers: keep, MarkdownDescription: "AuthProxy's internal id."},
	}
	for _, w := range rateLimitWindows {
		attrs[w.attr] = schema.Int64Attribute{Optional: true, Validators: []validator.Int64{int64Range{1, w.max}},
			MarkdownDescription: fmt.Sprintf("Requests allowed per window (1-%d); no limit of this kind when not set.", w.max)}
	}
	resp.Schema = schema.Schema{
		MarkdownDescription: "An organization rate-limit policy: up to five limits (per minute, hour, day, week, month), at least " +
			"one. A request needs room in every bucket that applies. Use it on a site (per caller or the site total), on one " +
			"federated tool, or on a service account; a change applies everywhere it is used.",
		Attributes: attrs,
	}
}

func (r *rateLimitPolicyResource) IdentitySchema(_ context.Context, _ resource.IdentitySchemaRequest, resp *resource.IdentitySchemaResponse) {
	resp.IdentitySchema = entityIdentitySchema()
}

func (r *rateLimitPolicyResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if data := configureData(req, resp); data != nil {
		r.data = data
	}
}

func (r *rateLimitPolicyResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	planOrganization(ctx, r.data, req, resp, "rate_limit_policy_id")
}

// ValidateConfig: at least one limit (AuthProxy refuses a policy without one). An unknown limit passes at plan time;
// Terraform validates again at apply with the known values, so one that turns out null fails there, before Create.
func (r *rateLimitPolicyResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var cfg rateLimitPolicyModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	for _, l := range cfg.limits() {
		if !l.IsNull() { // unknown counts: it will be a value
			return
		}
	}
	resp.Diagnostics.AddAttributeError(path.Root("requests_per_minute"), "Missing limit",
		"Set at least one of requests_per_minute, requests_per_hour, requests_per_day, requests_per_week, requests_per_month.")
}

func (m *rateLimitPolicyModel) limitFields(b map[string]any, nullWhenUnset bool) {
	for i, l := range m.limits() {
		switch {
		case !l.IsNull() && !l.IsUnknown():
			b[rateLimitWindows[i].field] = l.ValueInt64()
		case nullWhenUnset:
			b[rateLimitWindows[i].field] = nil
		}
	}
}

func (m *rateLimitPolicyModel) createBody() map[string]any {
	b := map[string]any{"name": m.Name.ValueString()}
	if s := m.Slug.ValueString(); !m.Slug.IsUnknown() && s != "" {
		b["slug"] = s
	}
	if d := m.Description.ValueString(); d != "" {
		b["description"] = d
	}
	m.limitFields(b, false)
	return b
}

// updateBody sends every limit (null removes one, as the API's update does; an omitted one would be kept), so a limit
// removed from the configuration is removed from the policy.
func (m *rateLimitPolicyModel) updateBody() map[string]any {
	b := map[string]any{"name": m.Name.ValueString(), "description": m.Description.ValueString()}
	m.limitFields(b, true)
	return b
}

func optInt64(p *int64) types.Int64 {
	if p == nil {
		return types.Int64Null()
	}
	return types.Int64Value(*p)
}

func (m *rateLimitPolicyModel) fromView(org string, v rateLimitPolicyView) {
	m.Organization = types.StringValue(org)
	m.Slug = types.StringValue(v.Slug)
	m.ID = types.StringValue(org + "/" + v.Slug)
	m.RateLimitPolicyID = types.StringValue(v.ID)
	m.Name = types.StringValue(v.Name)
	m.Description = types.StringValue("")
	if v.Description != nil {
		m.Description = types.StringValue(*v.Description)
	}
	for i, p := range []*int64{v.RequestsPerMinute, v.RequestsPerHour, v.RequestsPerDay, v.RequestsPerWeek, v.RequestsPerMonth} {
		*m.limits()[i] = optInt64(p)
	}
}

func (r *rateLimitPolicyResource) path(org string, slug ...string) string {
	return client.Path(append([]string{"api", org, "rate-limit-policies"}, slug...)...)
}

func (r *rateLimitPolicyResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan rateLimitPolicyModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	org := plan.Organization.ValueString()
	var out rateLimitPolicyEnvelope
	if err := r.data.client.Do(ctx, http.MethodPost, r.path(org), nil, plan.createBody(), &out); err != nil {
		addError(&resp.Diagnostics, "Could not create the rate-limit policy", err)
		return
	}
	plan.fromView(org, out.RateLimitPolicy)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
	resp.Diagnostics.Append(keepVersion(ctx, resp.Private, out.RateLimitPolicy.UpdatedAt)...)
	resp.Diagnostics.Append(resp.Identity.Set(ctx, entityIdentity(org, out.RateLimitPolicy.Slug))...)
}

func (r *rateLimitPolicyResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state rateLimitPolicyModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	org, slug := state.Organization.ValueString(), state.Slug.ValueString()
	var out rateLimitPolicyEnvelope
	err := r.data.client.Do(ctx, http.MethodGet, r.path(org, slug), nil, nil, &out)
	if client.IsNotFound(err) {
		if orgErr := goneOrError(ctx, r.data.client, org, "rate-limit-policies", err); orgErr != nil {
			addError(&resp.Diagnostics, "Could not read the rate-limit policy", orgErr)
			return
		}
		removeGone(ctx, resp, map[string]string{"organization": org, "slug": slug})
		return
	}
	if err != nil {
		addError(&resp.Diagnostics, "Could not read the rate-limit policy", err)
		return
	}
	state.fromView(org, out.RateLimitPolicy)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
	resp.Diagnostics.Append(keepVersion(ctx, resp.Private, out.RateLimitPolicy.UpdatedAt)...)
	resp.Diagnostics.Append(resp.Identity.Set(ctx, entityIdentity(org, slug))...)
}

func (r *rateLimitPolicyResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan rateLimitPolicyModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	org, slug := plan.Organization.ValueString(), plan.Slug.ValueString()
	var out rateLimitPolicyEnvelope
	// This update takes no version: compare it here, right before the write.
	err := r.data.client.Do(ctx, http.MethodGet, r.path(org, slug), nil, nil, &out)
	if err == nil {
		err = sameVersion(ctx, req.Private, out.RateLimitPolicy.UpdatedAt)
	}
	if err != nil {
		addError(&resp.Diagnostics, "Could not update the rate-limit policy", err)
		return
	}
	out = rateLimitPolicyEnvelope{} // a limit the answer leaves out must not stay from the read
	if err := r.data.client.Do(ctx, http.MethodPatch, r.path(org, slug), nil, plan.updateBody(), &out); err != nil {
		addError(&resp.Diagnostics, "Could not update the rate-limit policy", err)
		return
	}
	plan.fromView(org, out.RateLimitPolicy)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
	resp.Diagnostics.Append(keepVersion(ctx, resp.Private, out.RateLimitPolicy.UpdatedAt)...)
	resp.Diagnostics.Append(resp.Identity.Set(ctx, entityIdentity(org, slug))...)
}

func (r *rateLimitPolicyResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state rateLimitPolicyModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	org, slug := state.Organization.ValueString(), state.Slug.ValueString()
	// In use by a site, a tool rule or a service account: 409 in_use, shown as is.
	err := r.data.client.Do(ctx, http.MethodDelete, r.path(org, slug), url.Values{"confirm": {slug}}, nil, nil)
	if client.IsNotFound(err) {
		err = goneOrError(ctx, r.data.client, org, "rate-limit-policies", err)
	}
	if err != nil {
		addError(&resp.Diagnostics, "Could not delete the rate-limit policy", err)
	}
}

func (r *rateLimitPolicyResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	importEntity(ctx, req, resp)
}
