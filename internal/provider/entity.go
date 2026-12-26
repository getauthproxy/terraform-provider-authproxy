package provider

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/identityschema"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/getauthproxy/terraform-provider-authproxy/internal/client"
)

// Shared by the organization entities (x-resources: an organization + an immutable slug).

type entityIdentityModel struct {
	Organization types.String `tfsdk:"organization"`
	Slug         types.String `tfsdk:"slug"`
}

func entityIdentitySchema() identityschema.Schema {
	return identityschema.Schema{
		Attributes: map[string]identityschema.Attribute{
			"organization": identityschema.StringAttribute{RequiredForImport: true, Description: "The organization's slug."},
			"slug":         identityschema.StringAttribute{RequiredForImport: true, Description: "The object's slug in the organization."},
		},
	}
}

func entityIdentity(org, slug string) entityIdentityModel {
	return entityIdentityModel{Organization: types.StringValue(org), Slug: types.StringValue(slug)}
}

// configureData extracts the provider's data in a resource's Configure.
func configureData(req resource.ConfigureRequest, resp *resource.ConfigureResponse) *providerData {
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

// planOrganization fills `organization` from the provider when the resource doesn't set it, so a missing organization
// fails the plan, and a change of the provider's organization replaces the resource (as the Google provider does for
// `project`) instead of being ignored. `computed` are the attributes AuthProxy assigns, unknown after a replacement.
func planOrganization(ctx context.Context, data *providerData, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse, computed ...string) {
	if req.Plan.Raw.IsNull() || data == nil {
		return
	}
	var configured types.String
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("organization"), &configured)...)
	if resp.Diagnostics.HasError() || configured.IsUnknown() || (!configured.IsNull() && configured.ValueString() != "") {
		return
	}
	if data.organization == "" {
		resp.Diagnostics.AddAttributeError(path.Root("organization"), "No organization",
			"Set `organization` on the resource or on the provider (or AUTHPROXY_ORGANIZATION).")
		return
	}
	resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("organization"), data.organization)...)
	if req.State.Raw.IsNull() {
		return
	}
	var current types.String
	resp.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root("organization"), &current)...)
	if current.ValueString() != data.organization {
		resp.RequiresReplace = append(resp.RequiresReplace, path.Root("organization"))
		for _, attr := range append([]string{"id"}, computed...) {
			resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root(attr), types.StringUnknown())...)
		}
	}
}

// goneOrError decides what a 404 on one entity means. AuthProxy answers 404 both for a missing entity and for an
// organization the sign-in can't see (another environment or profile, a removed membership): only the first is "gone".
// `collection` is the entity list's path segment (`service-accounts`).
func goneOrError(ctx context.Context, c *client.Client, org, collection string, notFound error) error {
	err := c.Do(ctx, http.MethodGet, client.Path("api", org, collection), nil, nil, nil)
	if err == nil {
		return nil
	}
	if client.IsNotFound(err) {
		return fmt.Errorf("AuthProxy can't find the organization %q for this sign-in (wrong environment or profile, or "+
			"you are no longer a member): %w. Nothing was changed in state", org, notFound)
	}
	return err
}

// removeGone takes a resource that no longer exists out of the state, for the next plan to create again. Its identity is still
// set: Terraform before 1.12 and OpenTofu before 1.12 keep none, and the framework refuses a read that ends without one.
func removeGone(ctx context.Context, resp *resource.ReadResponse, identity map[string]string) {
	resp.State.RemoveResource(ctx)
	if resp.Identity == nil {
		return
	}
	for name, v := range identity {
		resp.Diagnostics.Append(resp.Identity.SetAttribute(ctx, path.Root(name), v)...)
	}
}

// importEntity takes `<organization>/<slug>` or an identity block and sets organization, slug, id and the identity.
func importEntity(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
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
	resp.Diagnostics.Append(resp.Identity.Set(ctx, entityIdentity(org, slug))...)
}
