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

// data "authproxy_workload_identity_presets": the CI and cloud platforms a service account's workload identity can
// name as a preset (workload_identity_presets_list, ADR-060). Read only: the catalogue is AuthProxy's.

type workloadPresetsDataSource struct{ data *providerData }

func newWorkloadPresetsDataSource() datasource.DataSource { return &workloadPresetsDataSource{} }

var _ datasource.DataSourceWithConfigure = (*workloadPresetsDataSource)(nil)

// The JSON tags read the API's catalogue; the tfsdk tags are the data source's attributes.
type presetParam struct {
	Key   string `json:"key" tfsdk:"key"`
	Label string `json:"label" tfsdk:"label"`
	Kind  string `json:"kind" tfsdk:"kind"`
	Hint  string `json:"hint" tfsdk:"hint"`
}

type presetIssuer struct {
	ID               string        `json:"id" tfsdk:"id"`
	Label            string        `json:"label" tfsdk:"label"`
	Template         string        `json:"template" tfsdk:"template"`
	Params           []presetParam `json:"params" tfsdk:"params"`
	RequiredAnyOf    []string      `json:"requiredAnyOf" tfsdk:"required_any_of"`
	PinnedFromIssuer []string      `json:"pinnedFromIssuer" tfsdk:"pinned_from_issuer"`
	SelfHosted       bool          `json:"selfHosted" tfsdk:"self_hosted"`
}

type presetField struct {
	Key      string   `json:"key" tfsdk:"key"`
	Claim    string   `json:"claim" tfsdk:"claim"`
	Path     []string `json:"path" tfsdk:"path"`
	Kind     string   `json:"kind" tfsdk:"kind"`
	Label    string   `json:"label" tfsdk:"label"`
	Hint     string   `json:"hint" tfsdk:"hint"`
	Example  string   `json:"example" tfsdk:"example"`
	Values   []string `json:"values" tfsdk:"values"`
	Wildcard string   `json:"wildcard" tfsdk:"wildcard"`
}

type presetSource struct {
	URL    string `json:"url" tfsdk:"url"`
	ReadOn string `json:"readOn" tfsdk:"read_on"`
}

type workloadPreset struct {
	ID         string         `json:"id" tfsdk:"id"`
	Label      string         `json:"label" tfsdk:"label"`
	Docs       string         `json:"docs" tfsdk:"docs"`
	Issuers    []presetIssuer `json:"issuers" tfsdk:"issuers"`
	Fields     []presetField  `json:"fields" tfsdk:"fields"`
	TenantWide *string        `json:"tenantWide" tfsdk:"tenant_wide"`
	Sources    []presetSource `json:"sources" tfsdk:"sources"`
}

type workloadPresetsModel struct {
	Organization types.String     `tfsdk:"organization"`
	Enabled      types.Bool       `tfsdk:"enabled"`
	Presets      []workloadPreset `tfsdk:"presets"`
}

func (d *workloadPresetsDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_workload_identity_presets"
}

func (d *workloadPresetsDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	d.data = dataSourceConfigureData(req, resp)
}

func (d *workloadPresetsDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	str := func(desc string) schema.StringAttribute {
		return schema.StringAttribute{Computed: true, MarkdownDescription: desc}
	}
	strs := func(desc string) schema.ListAttribute {
		return schema.ListAttribute{Computed: true, ElementType: types.StringType, MarkdownDescription: desc}
	}
	nested := func(desc string, attrs map[string]schema.Attribute) schema.ListNestedAttribute {
		return schema.ListNestedAttribute{Computed: true, MarkdownDescription: desc, NestedObject: schema.NestedAttributeObject{Attributes: attrs}}
	}
	resp.Schema = schema.Schema{
		MarkdownDescription: "The CI and cloud platforms AuthProxy knows as workload identity presets (ADR-060): their " +
			"issuers and parameters, the typed fields (claim, id or name) and the ids that must be pinned.",
		Attributes: map[string]schema.Attribute{
			"organization": schema.StringAttribute{
				Optional:            true,
				Computed:            true,
				MarkdownDescription: "The organization's slug; the provider's `organization` when not set.",
				Validators:          []validator.String{slugValue()},
			},
			"enabled": schema.BoolAttribute{Computed: true, MarkdownDescription: "Whether presets can be used in this AuthProxy environment."},
			"presets": nested("One per platform.", map[string]schema.Attribute{
				"id":    str("The preset's id, a workload identity's `preset`."),
				"label": str("Display name."),
				"docs":  str("The platform's documentation for its tokens."),
				"issuers": nested("The platform's issuers (variants).", map[string]schema.Attribute{
					"id":       str("The variant's id."),
					"label":    str("Display name."),
					"template": str("The issuer URL, with `{param}` placeholders."),
					"params": nested("The placeholders' parameters.", map[string]schema.Attribute{
						"key": str("Parameter key."), "label": str("Display name."), "kind": str("Its kind."), "hint": str("Where to find it."),
					}),
					"required_any_of":    strs("Fields of which at least one must be set."),
					"pinned_from_issuer": strs("Claims pinned from the issuer itself."),
					"self_hosted":        schema.BoolAttribute{Computed: true, MarkdownDescription: "A self-hosted variant (its own issuer URL)."},
				}),
				"fields": nested("The typed fields.", map[string]schema.Attribute{
					"key":      str("Field key."),
					"claim":    str("The token claim it matches."),
					"path":     strs("A nested claim's path; null for a top-level claim."),
					"kind":     str("`id` or `name` (pin ids, never names)."),
					"label":    str("Display name."),
					"hint":     str("Where to find the value."),
					"example":  str("An example value."),
					"values":   strs("The allowed values; null when free."),
					"wildcard": str("How a wildcard is written for it."),
				}),
				"tenant_wide": str("Why a configuration without a pinned id would trust a whole tenant; null when it can't."),
				"sources": nested("Where AuthProxy read the platform's token format.", map[string]schema.Attribute{
					"url": str("The source."), "read_on": str("When it was read."),
				}),
			}),
		},
	}
}

func (d *workloadPresetsDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var m workloadPresetsModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() || d.data == nil {
		return
	}
	org := m.Organization.ValueString()
	if org == "" {
		org = d.data.organization
	}
	if org == "" {
		resp.Diagnostics.AddError("No organization", "Set `organization` on the data source or on the provider (or AUTHPROXY_ORGANIZATION).")
		return
	}
	var out struct {
		Enabled bool             `json:"enabled"`
		Presets []workloadPreset `json:"presets"`
	}
	err := d.data.client.Do(ctx, http.MethodGet, client.Path("api", org, "workload-identity-presets"), nil, nil, &out)
	if client.IsNotFound(err) {
		resp.Diagnostics.AddError("Organization not found", orgNotVisible(org))
		return
	}
	if err != nil {
		addError(&resp.Diagnostics, "Could not read the workload identity presets", err)
		return
	}
	m.Organization = types.StringValue(org)
	m.Enabled = types.BoolValue(out.Enabled)
	m.Presets = out.Presets
	if m.Presets == nil {
		m.Presets = []workloadPreset{}
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}
