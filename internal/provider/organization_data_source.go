package provider

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/getauthproxy/terraform-provider-authproxy/internal/client"
)

// data "authproxy_organization": one organization of the signed-in person, from orgs_list (ADR-067 §6).

type organizationDataSource struct{ data *providerData }

func newOrganizationDataSource() datasource.DataSource { return &organizationDataSource{} }

var _ datasource.DataSourceWithConfigure = (*organizationDataSource)(nil)

type organizationModel struct {
	Slug             types.String `tfsdk:"slug"`
	ID               types.String `tfsdk:"id"`
	OrganizationID   types.String `tfsdk:"organization_id"`
	Name             types.String `tfsdk:"name"`
	Role             types.String `tfsdk:"role"`
	SubscriptionTier types.String `tfsdk:"subscription_tier"`
	CreatedAt        types.String `tfsdk:"created_at"`
}

type orgSummary struct {
	ID               string  `json:"id"`
	Name             string  `json:"name"`
	Slug             string  `json:"slug"`
	Role             string  `json:"role"`
	SubscriptionTier string  `json:"subscriptionTier"`
	CreatedAt        *string `json:"createdAt"`
}

func (d *organizationDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_organization"
}

func (d *organizationDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	d.data = dataSourceConfigureData(req, resp)
}

// dataSourceConfigureData extracts the provider's data in a data source's Configure.
func dataSourceConfigureData(req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) *providerData {
	if req.ProviderData == nil {
		return nil
	}
	data, ok := req.ProviderData.(*providerData)
	if !ok {
		resp.Diagnostics.AddError("Unexpected provider data", fmt.Sprintf("got %T", req.ProviderData))
		return nil
	}
	return data
}

func (d *organizationDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	computed := func(desc string) schema.StringAttribute {
		return schema.StringAttribute{Computed: true, MarkdownDescription: desc}
	}
	resp.Schema = schema.Schema{
		MarkdownDescription: "Reads one of the organizations the signed-in person is a member of. An organization this " +
			"sign-in can't see is an error, and so is one it can only view as an AuthProxy operator (ADR-070).",
		Attributes: map[string]schema.Attribute{
			"slug": schema.StringAttribute{
				Optional:            true,
				Computed:            true,
				MarkdownDescription: "The organization's slug; the provider's `organization` when not set.",
				Validators:          []validator.String{slugValue()},
			},
			"id":                computed("The organization's slug (the prefix of every resource id in it)."),
			"organization_id":   computed("AuthProxy's internal id."),
			"name":              computed("Display name."),
			"role":              computed("The signed-in person's role in it (`owner`, `admin`, `member`, ...)."),
			"subscription_tier": computed("Its plan."),
			"created_at":        computed("When it was created (ISO 8601); null when AuthProxy doesn't know."),
		},
	}
}

func (d *organizationDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var m organizationModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() || d.data == nil {
		return
	}
	slug := m.Slug.ValueString()
	if slug == "" {
		slug = d.data.organization
	}
	if slug == "" {
		resp.Diagnostics.AddError("No organization", "Set `slug` on the data source, or `organization` on the provider (or AUTHPROXY_ORGANIZATION).")
		return
	}
	orgs, err := listOrgs(ctx, d.data.client)
	if err != nil {
		addError(&resp.Diagnostics, "Could not list your organizations", err)
		return
	}
	for _, o := range orgs {
		if o.Slug != slug {
			continue
		}
		if o.Role == operatorRole {
			resp.Diagnostics.AddError("Operator view", operatorViewMessage(slug))
			return
		}
		m = organizationModel{
			Slug: types.StringValue(o.Slug), ID: types.StringValue(o.Slug), OrganizationID: types.StringValue(o.ID),
			Name: types.StringValue(o.Name), Role: types.StringValue(o.Role), SubscriptionTier: types.StringValue(o.SubscriptionTier),
			CreatedAt: optString(o.CreatedAt),
		}
		resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
		return
	}
	resp.Diagnostics.AddError("Organization not found", orgNotVisible(slug))
}

// orgNotVisible: the message for an organization this sign-in can't see (as goneOrError says it for resources).
func orgNotVisible(org string) string {
	return fmt.Sprintf("AuthProxy can't find the organization %q for this sign-in (wrong environment or profile, or "+
		"you are no longer a member).", org)
}

// operatorRole: the role orgs_list shows for a customer organization an AuthProxy operator can view (ADR-070). That view
// is a person's read-only dashboard view: Terraform must not copy a customer's configuration into a state file.
const operatorRole = "operator"

func operatorViewMessage(org string) string {
	return fmt.Sprintf("The organization %q is a customer organization you can only view in the dashboard (operator "+
		"access): Terraform doesn't read it.", org)
}

func listOrgs(ctx context.Context, c *client.Client) ([]orgSummary, error) {
	var out struct {
		Organizations []orgSummary `json:"organizations"`
	}
	if err := c.Do(ctx, http.MethodGet, client.Path("api", "orgs"), nil, nil, &out); err != nil {
		return nil, err
	}
	return out.Organizations, nil
}

// refuseOperatorView: an error when the sign-in sees org only through the operator view. An organization missing from
// the list is left to the read itself (its own "can't find the organization" error).
func refuseOperatorView(ctx context.Context, c *client.Client, org string) error {
	orgs, err := listOrgs(ctx, c)
	if err != nil {
		return fmt.Errorf("listing your organizations: %w", err)
	}
	for _, o := range orgs {
		if o.Slug == org && o.Role == operatorRole {
			return errors.New(operatorViewMessage(org))
		}
	}
	return nil
}
