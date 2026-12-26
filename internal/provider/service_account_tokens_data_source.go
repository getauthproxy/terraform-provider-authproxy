package provider

import (
	"context"
	"net/http"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/getauthproxy/terraform-provider-authproxy/internal/client"
)

// data "authproxy_service_account_tokens": the tokens of a service account as service_accounts_get lists them (never their
// values), for a check that warns before one ends. Terraform makes no tokens: it would have to keep them in its state.

type serviceAccountTokensDataSource struct{ data *providerData }

func newServiceAccountTokensDataSource() datasource.DataSource {
	return &serviceAccountTokensDataSource{}
}

var _ datasource.DataSourceWithConfigure = (*serviceAccountTokensDataSource)(nil)

type serviceAccountToken struct {
	ID         string  `json:"id" tfsdk:"id"`
	Name       string  `json:"name" tfsdk:"name"`
	Scopes     string  `json:"scopes" tfsdk:"scopes"`
	CreatedAt  *string `json:"createdAt" tfsdk:"created_at"`
	LastUsedAt *string `json:"lastUsedAt" tfsdk:"last_used_at"`
	ExpiresAt  *string `json:"expiresAt" tfsdk:"expires_at"`
}

type serviceAccountTokensModel struct {
	Organization   types.String          `tfsdk:"organization"`
	ServiceAccount types.String          `tfsdk:"service_account"`
	Tokens         []serviceAccountToken `tfsdk:"tokens"`
}

func (d *serviceAccountTokensDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_service_account_tokens"
}

func (d *serviceAccountTokensDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	d.data = dataSourceConfigureData(req, resp)
}

func (d *serviceAccountTokensDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	str := func(desc string) schema.StringAttribute {
		return schema.StringAttribute{Computed: true, MarkdownDescription: desc}
	}
	resp.Schema = schema.Schema{
		MarkdownDescription: "The tokens of a service account: names and dates, never a token's value. Terraform doesn't make service " +
			"tokens, since each would end up in its state; make them with the CLI or in the dashboard, and use this to warn before one " +
			"ends. See the guide [Rotate a service token](../guides/service-token-rotation).",
		Attributes: map[string]schema.Attribute{
			"organization": schema.StringAttribute{Optional: true, Computed: true, Validators: []validator.String{slugValue()},
				MarkdownDescription: "The organization's slug; the provider's `organization` when not set."},
			"service_account": schema.StringAttribute{Required: true, Validators: []validator.String{slugValue()},
				MarkdownDescription: "The service account's slug."},
			"tokens": schema.ListNestedAttribute{Computed: true, MarkdownDescription: "The tokens that weren't revoked, ended ones included.",
				NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
					"id":           str("AuthProxy's id of the token, to revoke it."),
					"name":         str("Its name."),
					"scopes":       str("Its scopes, separated by spaces."),
					"created_at":   str("When it was made (RFC 3339)."),
					"last_used_at": str("When it was last used, about; null when never."),
					"expires_at":   str("From this moment every site refuses it (RFC 3339); null without an end date."),
				}}},
		},
	}
}

func (d *serviceAccountTokensDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var m serviceAccountTokensModel
	if resp.Diagnostics.Append(req.Config.Get(ctx, &m)...); resp.Diagnostics.HasError() || d.data == nil {
		return
	}
	org, sa := m.Organization.ValueString(), m.ServiceAccount.ValueString()
	if org == "" {
		org = d.data.organization
	}
	if org == "" {
		resp.Diagnostics.AddError("No organization", "Set `organization` on the data source or on the provider (or AUTHPROXY_ORGANIZATION).")
		return
	}
	const action = "Could not read the service account's tokens"
	if err := refuseOperatorView(ctx, d.data.client, org); err != nil {
		addError(&resp.Diagnostics, action, err)
		return
	}
	var out struct {
		ServiceAccount struct {
			Tokens []serviceAccountToken `json:"tokens"`
		} `json:"serviceAccount"`
	}
	err := d.data.client.Do(ctx, http.MethodGet, client.Path("api", org, "service-accounts", sa), nil, nil, &out)
	if client.IsNotFound(err) {
		if orgErr := goneOrError(ctx, d.data.client, org, "service-accounts", err); orgErr != nil {
			err = orgErr
		}
	}
	if err != nil {
		addError(&resp.Diagnostics, action, err)
		return
	}
	m.Organization, m.Tokens = types.StringValue(org), out.ServiceAccount.Tokens
	if m.Tokens == nil {
		m.Tokens = []serviceAccountToken{}
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}
