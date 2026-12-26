package provider

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64default"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/objectplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/getauthproxy/terraform-provider-authproxy/internal/client"
)

// A site's custom domain (ADR-050) in two resources, as aws_acm_certificate and its validation, so that one apply does it
// all: authproxy_site_custom_domain claims the hostname and gives the two DNS records; the configuration creates them with
// the DNS provider's own resources; authproxy_site_custom_domain_activation waits until AuthProxy has seen them and holds a
// certificate, and can make it the site's main address.

type customDomainView struct {
	Hostname string `json:"hostname"`
	Status   string `json:"status"`
	Primary  bool   `json:"primary"`
	Records  []struct {
		Name    string `json:"name"`
		Value   string `json:"value"`
		Purpose string `json:"purpose"`
	} `json:"records"`
	Problem *struct {
		Message string `json:"message"`
	} `json:"problem"`
	Next string `json:"next"`
}

type customDomainEnvelope struct {
	CustomDomain *customDomainView `json:"customDomain"`
}

var dnsRecordAttrTypes = map[string]attr.Type{"type": types.StringType, "name": types.StringType, "value": types.StringType}

func dnsRecord(v *customDomainView, purpose, recordType string) types.Object {
	for _, r := range v.Records {
		if r.Purpose == purpose {
			return types.ObjectValueMust(dnsRecordAttrTypes, map[string]attr.Value{"type": types.StringValue(recordType),
				"name": types.StringValue(r.Name), "value": types.StringValue(r.Value)})
		}
	}
	return types.ObjectNull(dnsRecordAttrTypes)
}

// domainAction: a POST under the custom domain (`check`, `primary`) or the claim itself ("").
func (b *siteSettingBase) domainAction(ctx context.Context, org, site, action string, body map[string]any) (customDomainEnvelope, error) {
	segments := []string{"api", org, "sites", site, "custom-domain"}
	if action != "" {
		segments = append(segments, action)
	}
	var out customDomainEnvelope
	err := b.data.client.Do(ctx, http.MethodPost, client.Path(segments...), nil, body, &out)
	return out, err
}

type siteCustomDomainResource struct{ siteSettingBase }

func newSiteCustomDomainResource() resource.Resource {
	return &siteCustomDomainResource{siteSettingBase{typeName: "site_custom_domain", segment: "custom-domain", what: "custom domain"}}
}

var (
	_ resource.ResourceWithConfigure   = (*siteCustomDomainResource)(nil)
	_ resource.ResourceWithImportState = (*siteCustomDomainResource)(nil)
	_ resource.ResourceWithIdentity    = (*siteCustomDomainResource)(nil)
	_ resource.ResourceWithModifyPlan  = (*siteCustomDomainResource)(nil)
)

type siteCustomDomainModel struct {
	ID              types.String `tfsdk:"id"`
	Organization    types.String `tfsdk:"organization"`
	Site            types.String `tfsdk:"site"`
	Hostname        types.String `tfsdk:"hostname"`
	OwnershipRecord types.Object `tfsdk:"ownership_record"`
	TrafficRecord   types.Object `tfsdk:"traffic_record"`
	Status          types.String `tfsdk:"status"`
}

func (r *siteCustomDomainResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	attrs := r.keyAttributes()
	attrs["hostname"] = schema.StringAttribute{Required: true, PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
		Validators: []validator.String{matches(cimdHostRE, "a lowercase host name such as admin.example.com")},
		MarkdownDescription: "A subdomain you control, such as `admin.example.com`. Changing it replaces the domain: the old one stops " +
			"working for good."}
	record := func(desc string) schema.SingleNestedAttribute {
		return schema.SingleNestedAttribute{Computed: true, MarkdownDescription: desc,
			PlanModifiers: []planmodifier.Object{objectplanmodifier.UseStateForUnknown()},
			Attributes: map[string]schema.Attribute{
				"type":  schema.StringAttribute{Computed: true, MarkdownDescription: "`TXT` or `CNAME`."},
				"name":  schema.StringAttribute{Computed: true, MarkdownDescription: "The record's full name."},
				"value": schema.StringAttribute{Computed: true, MarkdownDescription: "The record's value."},
			}}
	}
	attrs["ownership_record"] = record("The TXT record that proves the domain is yours. Create it and keep it.")
	attrs["traffic_record"] = record("The CNAME record that sends visitors to AuthProxy. Create it (\"DNS only\" at Cloudflare) and keep it.")
	attrs["status"] = schema.StringAttribute{Computed: true,
		MarkdownDescription: "What AuthProxy last saw: `pending_ownership`, `pending_certificate`, `active`, `ownership_lost`, `moved`, `suspended` or `failed`."}
	resp.Schema = schema.Schema{
		MarkdownDescription: "Your own hostname for a site (one per site; owners and admins). It gives two DNS records to create and changes nothing " +
			"for visitors until `authproxy_site_custom_domain_activation` has seen them. The site's `<slug>.on.authproxy.app` address " +
			"always works. The hostname becomes public with its certificate. Destroy disconnects it for good.",
		Attributes: attrs,
	}
}

func (r *siteCustomDomainResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	r.siteSettingBase.ModifyPlan(ctx, req, resp)
	// status moves by itself; only a new claim makes it unknown.
	if !req.State.Raw.IsNull() && !req.Plan.Raw.IsNull() && !resp.Diagnostics.HasError() {
		var plan, state siteCustomDomainModel
		resp.Diagnostics.Append(resp.Plan.Get(ctx, &plan)...)
		resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
		if !resp.Diagnostics.HasError() && plan.Hostname.Equal(state.Hostname) && plan.Site.Equal(state.Site) && plan.Organization.Equal(state.Organization) {
			plan.Status = state.Status
			resp.Diagnostics.Append(resp.Plan.Set(ctx, &plan)...)
		}
	}
}

func (m *siteCustomDomainModel) fromView(v *customDomainView) {
	m.Hostname, m.Status = types.StringValue(v.Hostname), types.StringValue(v.Status)
	m.OwnershipRecord, m.TrafficRecord = dnsRecord(v, "ownership", "TXT"), dnsRecord(v, "traffic", "CNAME")
}

func (r *siteCustomDomainResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan siteCustomDomainModel
	if resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...); resp.Diagnostics.HasError() {
		return
	}
	org, site := plan.Organization.ValueString(), plan.Site.ValueString()
	out, err := r.domainAction(ctx, org, site, "", map[string]any{"hostname": plan.Hostname.ValueString()})
	var apiErr *client.APIError
	switch {
	case errors.As(err, &apiErr) && apiErr.Code == "custom_domain_exists":
		r.alreadyThere(&resp.Diagnostics, org+"/"+site)
		return
	case err == nil && out.CustomDomain == nil:
		err = errors.New("AuthProxy answered without the domain")
	}
	if err != nil {
		addError(&resp.Diagnostics, "Could not add the custom domain", err)
		return
	}
	plan.fromView(out.CustomDomain)
	plan.ID = types.StringValue(org + "/" + site)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
	resp.Diagnostics.Append(r.setKeys(ctx, &resp.State, resp.Identity, org, site)...)
}

// Update: nothing can change in place (another hostname, site or organization is another domain).
func (r *siteCustomDomainResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan siteCustomDomainModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *siteCustomDomainResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state siteCustomDomainModel
	if resp.Diagnostics.Append(req.State.Get(ctx, &state)...); resp.Diagnostics.HasError() {
		return
	}
	org, site := state.Organization.ValueString(), state.Site.ValueString()
	var now customDomainEnvelope
	found, err := r.readPart(ctx, org, site, &now)
	if err != nil {
		addError(&resp.Diagnostics, "Could not read the custom domain", err)
		return
	}
	if !found || now.CustomDomain == nil {
		removeGone(ctx, resp, map[string]string{"organization": org, "site": site})
		return
	}
	state.fromView(now.CustomDomain)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
	resp.Diagnostics.Append(r.setKeys(ctx, &resp.State, resp.Identity, org, site)...)
}

// Delete names the hostname it removes: when somebody replaced the domain meanwhile, theirs stays.
func (r *siteCustomDomainResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state siteCustomDomainModel
	if resp.Diagnostics.Append(req.State.Get(ctx, &state)...); resp.Diagnostics.HasError() {
		return
	}
	org, site := state.Organization.ValueString(), state.Site.ValueString()
	err := r.data.client.Do(ctx, http.MethodDelete, client.Path("api", org, "sites", site, "custom-domain"), url.Values{"confirm": {state.Hostname.ValueString()}}, nil, nil)
	if client.IsNotFound(err) {
		err = goneOrError(ctx, r.data.client, org, orgProbe, err)
	}
	if err != nil {
		addError(&resp.Diagnostics, "Could not remove the custom domain", err)
	}
}

// ---------------------------------------------------------------------------------------------------------------------
// authproxy_site_custom_domain_activation

type siteDomainActivationResource struct{ siteSettingBase }

func newSiteDomainActivationResource() resource.Resource {
	return &siteDomainActivationResource{siteSettingBase{typeName: "site_custom_domain_activation", segment: "custom-domain", what: "custom domain"}}
}

var (
	_ resource.ResourceWithConfigure   = (*siteDomainActivationResource)(nil)
	_ resource.ResourceWithImportState = (*siteDomainActivationResource)(nil)
	_ resource.ResourceWithIdentity    = (*siteDomainActivationResource)(nil)
	_ resource.ResourceWithModifyPlan  = (*siteDomainActivationResource)(nil)
)

type siteDomainActivationModel struct {
	ID             types.String `tfsdk:"id"`
	Organization   types.String `tfsdk:"organization"`
	Site           types.String `tfsdk:"site"`
	Hostname       types.String `tfsdk:"hostname"`
	Primary        types.Bool   `tfsdk:"primary"`
	TimeoutMinutes types.Int64  `tfsdk:"timeout_minutes"`
	Status         types.String `tfsdk:"status"`
}

const defaultActivationMinutes = 20

func (r *siteDomainActivationResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	attrs := r.keyAttributes()
	attrs["hostname"] = schema.StringAttribute{Required: true, PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
		Validators:          []validator.String{matches(cimdHostRE, "a lowercase host name such as admin.example.com")},
		MarkdownDescription: "The domain to wait for: `authproxy_site_custom_domain.<name>.hostname`. Make this resource depend on the DNS records."}
	attrs["primary"] = schema.BoolAttribute{Optional: true, Computed: true, Default: booldefault.StaticBool(false),
		MarkdownDescription: "Make it the site's main address: people are sent to it. Everyone signs in again once, in either direction (default false)."}
	attrs["timeout_minutes"] = schema.Int64Attribute{Optional: true, Computed: true, Default: int64default.StaticInt64(defaultActivationMinutes),
		Validators:          []validator.Int64{int64Range{1, 720}},
		MarkdownDescription: "How long an apply waits for the DNS records and the certificate (default 20, at most 720)."}
	attrs["status"] = schema.StringAttribute{Computed: true,
		MarkdownDescription: "What AuthProxy last saw; an apply waits until it is `active`."}
	resp.Schema = schema.Schema{
		MarkdownDescription: "Waits until a site's custom domain is active (AuthProxy sees both DNS records and has a certificate), and decides whether " +
			"it is the site's main address. When the domain stops being active, the next plan shows it and the apply waits for it again. Destroy makes the " +
			"permanent address the main one; the domain itself stays.",
		Attributes: attrs,
	}
}

func (r *siteDomainActivationResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	r.siteSettingBase.ModifyPlan(ctx, req, resp)
	if resp.Diagnostics.HasError() {
		return
	}
	was, will := types.BoolValue(false), types.BoolValue(false)
	if !req.Plan.Raw.IsNull() {
		resp.Diagnostics.Append(req.Plan.GetAttribute(ctx, path.Root("primary"), &will)...)
		// An apply ends with an active domain, or with an error: one that no longer is shows as a change, and is waited for.
		resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("status"), "active")...)
	}
	if !req.State.Raw.IsNull() {
		var status types.String
		resp.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root("primary"), &was)...)
		resp.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root("status"), &status)...)
		if s := status.ValueString(); s != "" && s != "active" && !req.Plan.Raw.IsNull() {
			resp.Diagnostics.AddWarning("The custom domain isn't active", fmt.Sprintf("AuthProxy says %q. The apply waits until it is active again. "+
				"While it isn't, primary = false makes the permanent address the main one, before the wait.", s))
		}
	} else if r.data != nil && !req.Plan.Raw.IsNull() {
		// Made the main address by hand, before this resource: the plan shows only an addition, so say what it switches.
		var org, site, hostname types.String
		resp.Diagnostics.Append(resp.Plan.GetAttribute(ctx, path.Root("organization"), &org)...)
		resp.Diagnostics.Append(resp.Plan.GetAttribute(ctx, path.Root("site"), &site)...)
		resp.Diagnostics.Append(resp.Plan.GetAttribute(ctx, path.Root("hostname"), &hostname)...)
		var now customDomainEnvelope
		if known(org) && known(site) && known(hostname) {
			if found, err := r.readPart(ctx, org.ValueString(), site.ValueString(), &now); err == nil && found && now.CustomDomain != nil &&
				now.CustomDomain.Hostname == hostname.ValueString() {
				was = types.BoolValue(now.CustomDomain.Primary)
			}
		}
	}
	if known(will) && was.ValueBool() != will.ValueBool() {
		resp.Diagnostics.AddWarning("Everyone signs in again", "This plan changes the site's main address: everybody who uses it signs in again once. API and MCP clients keep working on both addresses.")
	}
}

// pollEvery: AuthProxy checks a domain at most once per 30 seconds. The tests, whose API has no such limit, wait less.
func pollEvery() time.Duration {
	if ms, err := strconv.Atoi(os.Getenv("AUTHPROXY_TF_TEST_POLL_MS")); err == nil && ms > 0 {
		return time.Duration(ms) * time.Millisecond
	}
	return 31 * time.Second
}

// wait asks AuthProxy to check the domain until it is active. The last thing AuthProxy said is in the error.
func (r *siteDomainActivationResource) wait(ctx context.Context, org, site, hostname string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	last := "AuthProxy hasn't checked it yet"
	for {
		out, err := r.domainAction(ctx, org, site, "check", map[string]any{})
		var apiErr *client.APIError
		switch {
		case errors.As(err, &apiErr) && apiErr.Status == http.StatusTooManyRequests:
			// Somebody (or AuthProxy itself) checked a moment ago: read what that check saw.
			out = customDomainEnvelope{}
			if _, err = r.readPart(ctx, org, site, &out); err != nil {
				return err
			}
		case err != nil:
			return err
		}
		v := out.CustomDomain
		if v == nil || v.Hostname != hostname {
			return changedMeanwhile([]string{"the site's custom domain is no longer " + hostname})
		}
		if v.Status == "active" {
			return nil
		}
		last = v.Status + ". " + v.Next
		if v.Problem != nil {
			last = v.Status + ". " + v.Problem.Message + " " + v.Next
		}
		if time.Now().Add(pollEvery()).After(deadline) {
			return fmt.Errorf("%s isn't active after %s: %s Apply again to go on waiting (DNS changes can take hours); raise timeout_minutes to wait longer at once",
				hostname, timeout, last)
		}
		timer := time.NewTimer(pollEvery())
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func (r *siteDomainActivationResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan siteDomainActivationModel
	if resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...); resp.Diagnostics.HasError() {
		return
	}
	org, site := plan.Organization.ValueString(), plan.Site.ValueString()
	if !plan.Primary.ValueBool() {
		// Before the wait: a domain that broke while it was the main address must not stay it until it works again.
		var now customDomainEnvelope
		found, err := r.readPart(ctx, org, site, &now)
		if err == nil && found && now.CustomDomain != nil && now.CustomDomain.Primary && now.CustomDomain.Hostname == plan.Hostname.ValueString() {
			_, err = r.domainAction(ctx, org, site, "primary", map[string]any{"primary": false})
		}
		if err != nil {
			addError(&resp.Diagnostics, "Could not make the permanent address the main one", err)
			return
		}
	}
	if err := r.wait(ctx, org, site, plan.Hostname.ValueString(), time.Duration(plan.TimeoutMinutes.ValueInt64())*time.Minute); err != nil {
		addError(&resp.Diagnostics, "The custom domain isn't active", err)
		return
	}
	if _, err := r.domainAction(ctx, org, site, "primary", map[string]any{"primary": plan.Primary.ValueBool()}); err != nil {
		addError(&resp.Diagnostics, "The custom domain is active, but its main address could not be set", err)
		return
	}
	plan.ID = types.StringValue(org + "/" + site)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
	resp.Diagnostics.Append(r.setKeys(ctx, &resp.State, resp.Identity, org, site)...)
}

func (r *siteDomainActivationResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state siteDomainActivationModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	org, site := plan.Organization.ValueString(), plan.Site.ValueString()
	var now customDomainEnvelope
	found, err := r.readPart(ctx, org, site, &now)
	switch {
	case err != nil:
	case !found:
		err = siteGone(site)
	case now.CustomDomain == nil || now.CustomDomain.Hostname != plan.Hostname.ValueString():
		err = changedMeanwhile([]string{"the site's custom domain is no longer " + plan.Hostname.ValueString()})
	default:
		err = changedAttributes([]attributeValues{{"primary", state.Primary, types.BoolValue(now.CustomDomain.Primary), plan.Primary}})
	}
	setPrimary := func(to bool) {
		if err == nil && now.CustomDomain.Primary != to {
			_, err = r.domainAction(ctx, org, site, "primary", map[string]any{"primary": to})
		}
	}
	if !plan.Primary.ValueBool() {
		setPrimary(false) // before the wait, as in Create
	}
	if err == nil && now.CustomDomain.Status != "active" {
		if waitErr := r.wait(ctx, org, site, plan.Hostname.ValueString(), time.Duration(plan.TimeoutMinutes.ValueInt64())*time.Minute); waitErr != nil {
			addError(&resp.Diagnostics, "The custom domain isn't active", waitErr)
			if !plan.Primary.ValueBool() {
				resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("primary"), false)...) // written above
			}
			return
		}
	}
	if plan.Primary.ValueBool() {
		setPrimary(true)
	}
	if err != nil {
		addError(&resp.Diagnostics, "Could not change the site's main address", err)
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
	resp.Diagnostics.Append(r.setKeys(ctx, &resp.State, resp.Identity, org, site)...)
}

func (r *siteDomainActivationResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state siteDomainActivationModel
	if resp.Diagnostics.Append(req.State.Get(ctx, &state)...); resp.Diagnostics.HasError() {
		return
	}
	org, site := state.Organization.ValueString(), state.Site.ValueString()
	var now customDomainEnvelope
	found, err := r.readPart(ctx, org, site, &now)
	if err != nil {
		addError(&resp.Diagnostics, "Could not read the custom domain", err)
		return
	}
	v := now.CustomDomain
	if !found || v == nil || (!state.Hostname.IsNull() && v.Hostname != state.Hostname.ValueString()) {
		removeGone(ctx, resp, map[string]string{"organization": org, "site": site}) // gone, or another one
		return
	}
	state.Hostname, state.Primary, state.Status = types.StringValue(v.Hostname), types.BoolValue(v.Primary), types.StringValue(v.Status)
	if state.TimeoutMinutes.IsNull() {
		state.TimeoutMinutes = types.Int64Value(defaultActivationMinutes) // after an import
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
	resp.Diagnostics.Append(r.setKeys(ctx, &resp.State, resp.Identity, org, site)...)
}

func (r *siteDomainActivationResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state siteDomainActivationModel
	if resp.Diagnostics.Append(req.State.Get(ctx, &state)...); resp.Diagnostics.HasError() {
		return
	}
	org, site := state.Organization.ValueString(), state.Site.ValueString()
	var now customDomainEnvelope
	found, err := r.readPart(ctx, org, site, &now)
	// Only this domain: somebody may have connected another one since.
	if err == nil && found && now.CustomDomain != nil && now.CustomDomain.Primary && now.CustomDomain.Hostname == state.Hostname.ValueString() {
		_, err = r.domainAction(ctx, org, site, "primary", map[string]any{"primary": false})
	}
	if err != nil && !client.IsNotFound(err) {
		addError(&resp.Diagnostics, "Could not make the permanent address the main one", err)
	}
}
