package provider

// The entity data sources (ADR-067 §6, §16 #11): `data "authproxy_<type>"` for the site and every organization entity.
// Each one wraps its resource instead of repeating it: the schema is derived from the resource's (everything computed
// except the lookup keys, with what the resource keeps out of AuthProxy dropped), and a read runs the resource's own
// ImportState and Read, exactly what `terraform import` does, then keeps the attributes the data source has.
//
// Dropped from every data source, whatever the resource:
//   - write-only and sensitive attributes (secrets are never in state; a data source must not invent a place for them);
//   - `*_wo_version` counters (configuration of a write-only argument, not something AuthProxy holds);
//   - the per-type `dropped` attributes: create-only values AuthProxy doesn't hold (the site's template option and
//     initial identity providers), which a resource keeps from its own configuration.

import (
	"context"
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	dschema "github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	rschema "github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// entityDataSourceKind: one data source made from a resource.
type entityDataSourceKind struct {
	newResource func() resource.Resource
	// noun: what the error messages call it ("site", "identity provider").
	noun string
	// dropped: top-level attributes AuthProxy doesn't hold (create-only values the resource keeps from configuration).
	dropped []string
	// reserved: a message when the slug names something that isn't an entity (a built-in), else "".
	reserved func(slug string) string
}

// entityDataSourceKinds: every resource with an x-resources `read` operation (TestEveryReadableResourceHasADataSource).
var entityDataSourceKinds = []entityDataSourceKind{
	{newResource: newSiteResource, noun: "site", dropped: []string{"template_option", "initial_identity_providers"}},
	{newResource: newServiceAccountResource, noun: "service account"},
	{newResource: newIdentityProviderResource, noun: "identity provider", reserved: func(slug string) string {
		if builtInIdPs[slug] {
			return fmt.Sprintf("%q is a built-in identity provider: it has no settings to read. Attach it to sites by slug "+
				"with `authproxy_site_identity_provider`.", slug)
		}
		return ""
	}},
	{newResource: newAccessPolicyResource, noun: "access policy"},
	{newResource: newRateLimitPolicyResource, noun: "rate-limit policy"},
	// spec_document: AuthProxy never returns an inline spec (the resource keeps the configured one).
	{newResource: newMCPServerResource, noun: "MCP server", dropped: []string{"spec_document"}},
	{newResource: newRegisteredClientResource, noun: "registered client"},
	{newResource: newExportDestinationResource, noun: "export destination"},
	// confirm_invalidate: consent to a change, not something AuthProxy holds.
	{newResource: newConnectionProviderResource, noun: "connection provider", dropped: []string{"confirm_invalidate"}},
}

func entityDataSources() []func() datasource.DataSource {
	out := make([]func() datasource.DataSource, 0, len(entityDataSourceKinds))
	for _, k := range entityDataSourceKinds {
		out = append(out, func() datasource.DataSource { return &entityDataSource{kind: k} })
	}
	return out
}

type entityDataSource struct {
	kind entityDataSourceKind
	data *providerData
}

var _ datasource.DataSourceWithConfigure = (*entityDataSource)(nil)

func (d *entityDataSource) Metadata(ctx context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	r := &resource.MetadataResponse{}
	d.kind.newResource().Metadata(ctx, resource.MetadataRequest{ProviderTypeName: req.ProviderTypeName}, r)
	resp.TypeName = r.TypeName
}

func (d *entityDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}
	data, ok := req.ProviderData.(*providerData)
	if !ok {
		resp.Diagnostics.AddError("Unexpected provider data", fmt.Sprintf("got %T", req.ProviderData))
		return
	}
	d.data = data
}

func (d *entityDataSource) resourceSchema(ctx context.Context) (rschema.Schema, diag.Diagnostics) {
	resp := &resource.SchemaResponse{}
	d.kind.newResource().Schema(ctx, resource.SchemaRequest{}, resp)
	return resp.Schema, resp.Diagnostics
}

// keptAttribute: whether the data source shows a resource attribute (see the file comment).
func keptAttribute(name string, a rschema.Attribute, dropped []string) bool {
	if a.IsWriteOnly() || a.IsSensitive() || strings.HasSuffix(name, "_wo_version") || strings.HasSuffix(name, "_wo") {
		return false
	}
	for _, n := range dropped {
		if n == name {
			return false
		}
	}
	return true
}

func (d *entityDataSource) Schema(ctx context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	rs, diags := d.resourceSchema(ctx)
	resp.Diagnostics.Append(diags...)
	if len(rs.Blocks) > 0 {
		resp.Diagnostics.AddError("Data source schema", fmt.Sprintf("%s: the resource has blocks, which the data source can't convert", d.kind.noun))
		return
	}
	attrs, err := dataSourceAttributes(rs.Attributes, d.kind.dropped)
	if err != nil {
		resp.Diagnostics.AddError("Data source schema", err.Error())
		return
	}
	attrs["organization"] = dschema.StringAttribute{
		Optional:            true,
		Computed:            true,
		MarkdownDescription: "The organization's slug; the provider's `organization` when not set.",
		Validators:          []validator.String{slugValue()},
	}
	attrs["slug"] = dschema.StringAttribute{
		Required:            true,
		MarkdownDescription: fmt.Sprintf("The %s's slug in the organization.", d.kind.noun),
		Validators:          []validator.String{slugValue()},
	}
	typeName := &datasource.MetadataResponse{}
	d.Metadata(ctx, datasource.MetadataRequest{ProviderTypeName: "authproxy"}, typeName)
	resp.Schema = dschema.Schema{
		MarkdownDescription: fmt.Sprintf("Reads one %s by slug: the attributes of the `%s` resource that AuthProxy holds "+
			"(never a secret: write-only arguments and their versions are not here). A %s that doesn't exist is an error.",
			d.kind.noun, typeName.TypeName, d.kind.noun),
		Attributes: attrs,
	}
}

// dataSourceAttributes converts resource attributes into computed data-source attributes, without the ones
// keptAttribute refuses (at any depth). `dropped` applies at the top level only.
func dataSourceAttributes(in map[string]rschema.Attribute, dropped []string) (map[string]dschema.Attribute, error) {
	out := map[string]dschema.Attribute{}
	for name, a := range in {
		if !keptAttribute(name, a, dropped) {
			continue
		}
		desc := a.GetMarkdownDescription()
		switch a := a.(type) {
		case rschema.StringAttribute:
			out[name] = dschema.StringAttribute{Computed: true, MarkdownDescription: desc}
		case rschema.BoolAttribute:
			out[name] = dschema.BoolAttribute{Computed: true, MarkdownDescription: desc}
		case rschema.Int64Attribute:
			out[name] = dschema.Int64Attribute{Computed: true, MarkdownDescription: desc}
		case rschema.Float64Attribute:
			out[name] = dschema.Float64Attribute{Computed: true, MarkdownDescription: desc}
		case rschema.ListAttribute:
			out[name] = dschema.ListAttribute{Computed: true, ElementType: a.ElementType, MarkdownDescription: desc}
		case rschema.SetAttribute:
			out[name] = dschema.SetAttribute{Computed: true, ElementType: a.ElementType, MarkdownDescription: desc}
		case rschema.MapAttribute:
			out[name] = dschema.MapAttribute{Computed: true, ElementType: a.ElementType, MarkdownDescription: desc}
		case rschema.SingleNestedAttribute:
			nested, err := dataSourceAttributes(a.Attributes, nil)
			if err != nil {
				return nil, fmt.Errorf("%s.%w", name, err)
			}
			out[name] = dschema.SingleNestedAttribute{Computed: true, Attributes: nested, MarkdownDescription: desc}
		case rschema.ListNestedAttribute:
			nested, err := dataSourceAttributes(a.NestedObject.Attributes, nil)
			if err != nil {
				return nil, fmt.Errorf("%s.%w", name, err)
			}
			out[name] = dschema.ListNestedAttribute{Computed: true, NestedObject: dschema.NestedAttributeObject{Attributes: nested}, MarkdownDescription: desc}
		case rschema.SetNestedAttribute:
			nested, err := dataSourceAttributes(a.NestedObject.Attributes, nil)
			if err != nil {
				return nil, fmt.Errorf("%s.%w", name, err)
			}
			// A set element without some of its attributes could equal another one: refuse rather than merge them.
			if len(nested) != len(a.NestedObject.Attributes) {
				return nil, fmt.Errorf("%s: a set of objects can't drop attributes (elements could collide)", name)
			}
			out[name] = dschema.SetNestedAttribute{Computed: true, NestedObject: dschema.NestedAttributeObject{Attributes: nested}, MarkdownDescription: desc}
		default:
			return nil, fmt.Errorf("%s: no data-source conversion for %T", name, a)
		}
	}
	return out, nil
}

// newZero: a new zero value of a pointer's element type. The private state the resource calls need is of a type
// internal to the framework (it always hands resources an initialized one, and `SetKey` on a nil one is an error):
// type inference names it here, so a framework change fails to compile instead of failing at run time.
func newZero[T any](_ *T) *T { return new(T) }

func (d *entityDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var org, slug types.String
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("organization"), &org)...)
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("slug"), &slug)...)
	if resp.Diagnostics.HasError() || d.data == nil {
		return
	}
	orgSlug := org.ValueString()
	if orgSlug == "" {
		orgSlug = d.data.organization
	}
	if orgSlug == "" {
		resp.Diagnostics.AddAttributeError(path.Root("organization"), "No organization",
			"Set `organization` on the data source or on the provider (or AUTHPROXY_ORGANIZATION).")
		return
	}
	if d.kind.reserved != nil {
		if msg := d.kind.reserved(slug.ValueString()); msg != "" {
			resp.Diagnostics.AddAttributeError(path.Root("slug"), "Not a "+d.kind.noun+" entity", msg)
			return
		}
	}
	if err := refuseOperatorView(ctx, d.data.client, orgSlug); err != nil {
		addError(&resp.Diagnostics, "Could not read the "+d.kind.noun, err)
		return
	}
	state, found, diags := d.readResource(ctx, orgSlug, slug.ValueString())
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	if !found {
		resp.Diagnostics.AddError(fmt.Sprintf("No such %s", d.kind.noun),
			fmt.Sprintf("The organization %q has no %s with the slug %q.", orgSlug, d.kind.noun, slug.ValueString()))
		return
	}
	target := resp.State.Schema.Type().TerraformType(ctx)
	raw, err := projectValue(state.Raw, target)
	if err != nil {
		resp.Diagnostics.AddError("Could not read the "+d.kind.noun, err.Error())
		return
	}
	resp.State.Raw = raw
}

// readResource runs the resource's ImportState then Read for organization/slug, as `terraform import` would. found is
// false when the resource's Read removed it (AuthProxy answered 404 and the organization is visible: the resource's
// own check turns a hidden organization into an error).
func (d *entityDataSource) readResource(ctx context.Context, org, slug string) (tfsdk.State, bool, diag.Diagnostics) {
	var diags diag.Diagnostics
	r := d.kind.newResource()
	if c, ok := r.(resource.ResourceWithConfigure); ok {
		cr := &resource.ConfigureResponse{}
		c.Configure(ctx, resource.ConfigureRequest{ProviderData: d.data}, cr)
		diags.Append(cr.Diagnostics...)
	}
	rs, sd := d.resourceSchema(ctx)
	diags.Append(sd...)
	withID, ok1 := r.(resource.ResourceWithIdentity)
	importer, ok2 := r.(resource.ResourceWithImportState)
	if !ok1 || !ok2 {
		diags.AddError("Data source", fmt.Sprintf("%T has no import or identity", r))
	}
	if diags.HasError() {
		return tfsdk.State{}, false, diags
	}
	ir := &resource.IdentitySchemaResponse{}
	withID.IdentitySchema(ctx, resource.IdentitySchemaRequest{}, ir)
	diags.Append(ir.Diagnostics...)
	identity := &tfsdk.ResourceIdentity{Schema: ir.IdentitySchema, Raw: tftypes.NewValue(ir.IdentitySchema.Type().TerraformType(ctx), nil)}
	imp := &resource.ImportStateResponse{
		State:    tfsdk.State{Schema: rs, Raw: tftypes.NewValue(rs.Type().TerraformType(ctx), nil)},
		Identity: identity,
	}
	imp.Private = newZero(imp.Private)
	importer.ImportState(ctx, resource.ImportStateRequest{ID: org + "/" + slug}, imp)
	diags.Append(imp.Diagnostics...)
	if diags.HasError() {
		return tfsdk.State{}, false, diags
	}
	outIdentity := *imp.Identity
	read := &resource.ReadResponse{State: imp.State, Private: imp.Private, Identity: &outIdentity}
	r.Read(ctx, resource.ReadRequest{State: imp.State, Private: imp.Private, Identity: imp.Identity}, read)
	diags.Append(read.Diagnostics...)
	if diags.HasError() {
		return tfsdk.State{}, false, diags
	}
	return read.State, !read.State.Raw.IsNull(), diags
}

// projectValue keeps, from a resource state value, the attributes of the data source's type (at any depth).
func projectValue(v tftypes.Value, t tftypes.Type) (tftypes.Value, error) {
	if !v.IsKnown() {
		return tftypes.NewValue(t, tftypes.UnknownValue), nil
	}
	if v.IsNull() {
		return tftypes.NewValue(t, nil), nil
	}
	switch tt := t.(type) {
	case tftypes.Object:
		var in map[string]tftypes.Value
		if err := v.As(&in); err != nil {
			return tftypes.Value{}, err
		}
		out := map[string]tftypes.Value{}
		for name, at := range tt.AttributeTypes {
			src, ok := in[name]
			if !ok {
				return tftypes.Value{}, fmt.Errorf("attribute %q missing from the resource state", name)
			}
			pv, err := projectValue(src, at)
			if err != nil {
				return tftypes.Value{}, fmt.Errorf("%s: %w", name, err)
			}
			out[name] = pv
		}
		return tftypes.NewValue(tt, out), nil
	case tftypes.List, tftypes.Set:
		var in []tftypes.Value
		if err := v.As(&in); err != nil {
			return tftypes.Value{}, err
		}
		elem := elementType(tt)
		out := make([]tftypes.Value, 0, len(in))
		for _, e := range in {
			pv, err := projectValue(e, elem)
			if err != nil {
				return tftypes.Value{}, err
			}
			out = append(out, pv)
		}
		return tftypes.NewValue(tt, out), nil
	case tftypes.Map:
		var in map[string]tftypes.Value
		if err := v.As(&in); err != nil {
			return tftypes.Value{}, err
		}
		out := map[string]tftypes.Value{}
		for k, e := range in {
			pv, err := projectValue(e, tt.ElementType)
			if err != nil {
				return tftypes.Value{}, err
			}
			out[k] = pv
		}
		return tftypes.NewValue(tt, out), nil
	default:
		if !v.Type().Equal(t) {
			return tftypes.Value{}, fmt.Errorf("type %s, want %s", v.Type(), t)
		}
		return v, nil
	}
}

func elementType(t tftypes.Type) tftypes.Type {
	if l, ok := t.(tftypes.List); ok {
		return l.ElementType
	}
	return t.(tftypes.Set).ElementType
}
