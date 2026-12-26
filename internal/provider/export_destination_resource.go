package provider

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/getauthproxy/terraform-provider-authproxy/internal/client"
)

// authproxy_export_destination: an HTTPS endpoint that receives the organization's events, the registry's
// export_destinations_create / _get / _update / _delete (x-resources `export_destination`, key `destination`; ADR-058,
// ADR-061). AuthProxy never gives back the URL (it may hold a token) or a header's value: both are write-only here, and the
// host, which it shows, is what a plan compares. The signing secret of a webhook is shown once and never decoded.

type exportDestinationResource struct{ data *providerData }

func newExportDestinationResource() resource.Resource { return &exportDestinationResource{} }

var (
	_ resource.ResourceWithConfigure      = (*exportDestinationResource)(nil)
	_ resource.ResourceWithImportState    = (*exportDestinationResource)(nil)
	_ resource.ResourceWithIdentity       = (*exportDestinationResource)(nil)
	_ resource.ResourceWithModifyPlan     = (*exportDestinationResource)(nil)
	_ resource.ResourceWithValidateConfig = (*exportDestinationResource)(nil)
)

type exportDestinationModel struct {
	ID               types.String `tfsdk:"id"`
	Organization     types.String `tfsdk:"organization"`
	Slug             types.String `tfsdk:"slug"`
	Name             types.String `tfsdk:"name"`
	Type             types.String `tfsdk:"type"`
	URLWO            types.String `tfsdk:"url_wo"`
	URLWOVersion     types.Int64  `tfsdk:"url_wo_version"`
	Host             types.String `tfsdk:"host"`
	Datasets         types.Set    `tfsdk:"datasets"`
	Sites            types.Set    `tfsdk:"sites"`
	Tunnels          types.Set    `tfsdk:"tunnels"`
	Headers          types.List   `tfsdk:"headers"`
	HeadersWOVersion types.Int64  `tfsdk:"headers_wo_version"`
	Protocol         types.String `tfsdk:"protocol"`
	Encoding         types.String `tfsdk:"encoding"`
	Gzip             types.Bool   `tfsdk:"gzip"`
	Paused           types.Bool   `tfsdk:"paused"`
}

type exportHeaderModel struct {
	Name    types.String `tfsdk:"name"`
	ValueWO types.String `tfsdk:"value_wo"`
}

var exportHeaderType = types.ObjectType{AttrTypes: map[string]attr.Type{"name": types.StringType, "value_wo": types.StringType}}

type exportDestinationView struct {
	Slug           string   `json:"slug"`
	Name           string   `json:"name"`
	Host           string   `json:"host"`
	Datasets       []string `json:"datasets"`
	Sites          []string `json:"sites"`
	Tunnels        []string `json:"tunnels"`
	AuthHeaderName *string  `json:"authHeaderName"`
	Type           string   `json:"type"`
	Encoding       *string  `json:"encoding"`
	Protocol       *string  `json:"protocol"`
	HeaderNames    []string `json:"headerNames"`
	Gzip           bool     `json:"gzip"`
	Status         string   `json:"status"`
	UpdatedAt      *string  `json:"updatedAt"`
}

type exportDestinationEnvelope struct {
	ExportDestination exportDestinationView `json:"exportDestination"`
	// revealedCredential (the signing secret, shown once) is deliberately not decoded: it never reaches state or logs.
}

func (r *exportDestinationResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_export_destination"
}

var (
	exportHeaderRE         = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,64}$")
	exportReservedHeaderRE = regexp.MustCompile(`(?i)^(host|content-type|content-length|content-encoding|transfer-encoding|connection|cookie|user-agent|webhook-.*|x-authproxy-.*|cf-.*|grpc-.*|x-grpc-web|te|x-forwarded-.*|forwarded)$`)
)

func exportHeaderName() stringRule {
	return stringRule{desc: "an HTTP header name", check: func(v string) string {
		switch {
		case !exportHeaderRE.MatchString(v):
			return "must be an HTTP header name (64 characters at most)"
		case exportReservedHeaderRE.MatchString(v):
			return "is set by AuthProxy itself"
		}
		return ""
	}}
}

// secretURL: an https URL, never quoted in the message (it may hold a token).
func secretURL() stringRule {
	return stringRule{desc: "an https:// URL", check: func(v string) string {
		switch {
		case len(v) > 2048:
			return "is too long (2048 characters at most)"
		case httpsURL().check(v) != "" || exportHost(v) == "":
			return "must be an https:// URL"
		case strings.ContainsFunc(exportHost(v), func(r rune) bool { return r > 0x7e }):
			return "must spell its host in ASCII (xn--…)"
		case strings.Contains(v, "#"):
			return "must not contain a fragment (#…)"
		}
		return ""
	}}
}

// exportHost: a URL's host as AuthProxy shows it (lower case, no port, no final dot).
func exportHost(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
}

func (r *exportDestinationResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	replace := []planmodifier.String{stringplanmodifier.RequiresReplace(), stringplanmodifier.UseStateForUnknown()}
	keep := []planmodifier.String{stringplanmodifier.UseStateForUnknown()}
	slugs := func(desc string, min int) schema.SetAttribute {
		return schema.SetAttribute{ElementType: types.StringType, Optional: true, MarkdownDescription: desc,
			Validators: []validator.Set{eachString{rule: slugValue(), min: min, max: 100}}}
	}
	resp.Schema = schema.Schema{
		MarkdownDescription: "An HTTPS endpoint that receives the organization's events (sign-ins, requests, tool calls, tunnels, the audit " +
			"log) every 5 minutes, as a signed webhook or as OpenTelemetry logs. The URL and the headers' values are write-only: they " +
			"never go to state. Owners and admins only; every owner is emailed when one is made or its URL changes.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{Computed: true, PlanModifiers: keep,
				MarkdownDescription: "`<organization>/<slug>`, also the import id."},
			"organization": schema.StringAttribute{Optional: true, Computed: true, PlanModifiers: replace,
				Validators:          []validator.String{slugValue()},
				MarkdownDescription: "The organization's slug; the provider's `organization` when not set. Changing it replaces the destination."},
			"slug": schema.StringAttribute{Optional: true, Computed: true, PlanModifiers: replace,
				Validators:          []validator.String{slugValue()},
				MarkdownDescription: "Its slug in the organization; made from `name` when not set. Changing it replaces the destination, which starts anew."},
			"name": schema.StringAttribute{Required: true, Validators: []validator.String{trimmedText(1, 80)},
				MarkdownDescription: "Name in the dashboard."},
			"type": schema.StringAttribute{Optional: true, Computed: true, Default: stringdefault.StaticString("webhook"),
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()}, Validators: []validator.String{oneOf("webhook", "otlp")},
				MarkdownDescription: "`webhook` (default: signed batches of one JSON event per line) or `otlp` (OpenTelemetry logs). Changing it replaces the destination."},
			"url_wo": schema.StringAttribute{Required: true, WriteOnly: true, Sensitive: true, Validators: []validator.String{secretURL()},
				MarkdownDescription: "The endpoint. **Write-only** (Terraform 1.11+): never stored in state, since its path or query may hold a " +
					"token. Sent on create, when its host isn't the one AuthProxy has, and when `url_wo_version` or `protocol` changes: " +
					"change the version with the port, the path or the query. With `otlp` over `http`, `/v1/logs` is added; over `grpc`, give the host and port only."},
			"url_wo_version": schema.Int64Attribute{Optional: true, MarkdownDescription: "Change it to send `url_wo` again."},
			"host": schema.StringAttribute{Computed: true, PlanModifiers: keep,
				MarkdownDescription: "The endpoint's host, all AuthProxy shows of the URL."},
			"datasets": schema.SetAttribute{Required: true, ElementType: types.StringType,
				Validators:          []validator.Set{eachString{rule: oneOf("access", "signins", "tools", "tunnel", "audit"), min: 1, max: 5}},
				MarkdownDescription: "What to send: `access` (requests), `signins`, `tools` (MCP tool calls), `tunnel`, `audit` (changes in the organization)."},
			"sites": slugs("Only these sites (slugs); every site, also later ones, when not set.", 1),
			"tunnels": slugs("Dataset `tunnel`: only these MCP servers and APIs with a tunnel of their own (slugs; `[]` for none); all of them when "+
				"not set.", 0),
			"headers": schema.ListNestedAttribute{Optional: true,
				MarkdownDescription: "Headers your endpoint checks: one for `webhook`, up to three for `otlp`. AuthProxy holds the values encrypted " +
					"and shows the names only.",
				NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
					"name": schema.StringAttribute{Required: true, Validators: []validator.String{exportHeaderName()},
						MarkdownDescription: "The header, such as `Authorization`."},
					"value_wo": schema.StringAttribute{Required: true, WriteOnly: true, Sensitive: true, Validators: []validator.String{secretText(2000)},
						MarkdownDescription: "Its value, such as `Bearer …`. **Write-only**: never stored in state. The values are sent together: on " +
							"create, when a name or `headers_wo_version` changes, and when the URL's host changes."},
				}}},
			"headers_wo_version": schema.Int64Attribute{Optional: true, MarkdownDescription: "Change it to send the headers' values again (a rotation)."},
			"protocol": schema.StringAttribute{Optional: true, Computed: true, Validators: []validator.String{oneOf("http", "grpc")},
				MarkdownDescription: "`otlp`: `http` (when not set) or `grpc`."},
			"encoding": schema.StringAttribute{Optional: true, Computed: true, Validators: []validator.String{oneOf("protobuf", "json")},
				MarkdownDescription: "`otlp`: `protobuf` (when not set) or `json` (over `http` only)."},
			"gzip": schema.BoolAttribute{Optional: true, Computed: true, Default: booldefault.StaticBool(false),
				MarkdownDescription: "Send the batches compressed."},
			"paused": schema.BoolAttribute{Optional: true, Computed: true, Default: booldefault.StaticBool(false),
				MarkdownDescription: "`true` stops deliveries; `false` resumes them where they stopped."},
		},
	}
}

func (r *exportDestinationResource) IdentitySchema(_ context.Context, _ resource.IdentitySchemaRequest, resp *resource.IdentitySchemaResponse) {
	resp.IdentitySchema = entityIdentitySchema()
}

func (r *exportDestinationResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if data := configureData(req, resp); data != nil {
		r.data = data
	}
}

func (r *exportDestinationResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var c exportDestinationModel
	if resp.Diagnostics.Append(req.Config.Get(ctx, &c)...); resp.Diagnostics.HasError() {
		return
	}
	bad := func(name, msg string) { resp.Diagnostics.AddAttributeError(path.Root(name), "Invalid value", msg) }
	otlp := c.Type.ValueString() == "otlp"
	if !c.Type.IsUnknown() {
		if !otlp && known(c.Protocol) {
			bad("protocol", "goes with type = \"otlp\"")
		}
		if !otlp && known(c.Encoding) {
			bad("encoding", "goes with type = \"otlp\"")
		}
		if n, max := len(c.Headers.Elements()), map[bool]int{true: 3, false: 1}[otlp]; n > max {
			bad("headers", "has too many entries: one for a webhook, three at most for otlp")
		}
	}
	if c.Protocol.ValueString() == "grpc" && c.Encoding.ValueString() == "json" {
		bad("encoding", "json goes over http only")
	}
	if known(c.Headers) && len(c.Headers.Elements()) == 0 {
		bad("headers", "is empty: leave it out for none")
	}
	seen := map[string]bool{}
	for _, n := range headerNames(c.Headers) {
		if n = strings.ToLower(n); n != "" && seen[n] {
			bad("headers", "lists a name twice")
		}
		seen[n] = true
	}
}

// headerNames: the names in order; "" for one that isn't known yet.
func headerNames(l types.List) []string {
	out := []string{}
	for _, e := range l.Elements() {
		if o, ok := e.(types.Object); ok {
			n, _ := o.Attributes()["name"].(types.String)
			out = append(out, n.ValueString())
		}
	}
	return out
}

func (r *exportDestinationResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	planOrganization(ctx, r.data, req, resp)
	if req.Plan.Raw.IsNull() || resp.Diagnostics.HasError() {
		return
	}
	var cfg, plan, state exportDestinationModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	resp.Diagnostics.Append(resp.Plan.Get(ctx, &plan)...)
	creating := req.State.Raw.IsNull()
	if !creating {
		resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	}
	if resp.Diagnostics.HasError() {
		return
	}
	set := func(name string, v any) { resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root(name), v)...) }
	for name, f := range map[string]struct {
		cfg  types.String
		otlp string
	}{"protocol": {cfg.Protocol, "http"}, "encoding": {cfg.Encoding, "protobuf"}} {
		switch {
		case !f.cfg.IsNull() || plan.Type.IsUnknown():
		case plan.Type.ValueString() == "otlp":
			set(name, f.otlp)
		default:
			set(name, types.StringNull())
		}
	}
	// The host is what can be seen of the URL: another one than AuthProxy's is a change, whoever made it.
	host := state.Host
	switch {
	case known(cfg.URLWO):
		host = types.StringValue(exportHost(cfg.URLWO.ValueString()))
	case creating || cfg.URLWO.IsUnknown() || !plan.URLWOVersion.Equal(state.URLWOVersion):
		host = types.StringUnknown()
	}
	set("host", host)
	switch {
	case creating && plan.Type.ValueString() == "webhook":
		resp.Diagnostics.AddWarning("The signing secret isn't stored by Terraform", "AuthProxy generates the webhook's signing secret and "+
			"shows it once; Terraform doesn't keep it. To read one, rotate it in the dashboard or with `authproxy export-destinations "+
			"rotate-secret` (see its --help) and give it to your endpoint.")
	case !creating && !host.Equal(state.Host) && !plan.Headers.IsNull() && plan.HeadersWOVersion.Equal(state.HeadersWOVersion):
		resp.Diagnostics.AddAttributeWarning(path.Root("url_wo"), "The host changes: the headers' values are sent with it",
			"AuthProxy needs the headers again for a new host, so this apply sends the configured values, and deliveries carry them there. "+
				"Make sure they are meant for the new host.")
	}
}

func setOrNil(s types.Set) any {
	if s.IsNull() {
		return nil
	}
	return setStrings(s)
}

// headersInput: the configured headers with their values (from the configuration: a plan never has them).
func headersInput(ctx context.Context, cfg types.List, diags *diag.Diagnostics) []map[string]string {
	var list []exportHeaderModel
	diags.Append(cfg.ElementsAs(ctx, &list, false)...)
	out := []map[string]string{}
	for _, h := range list {
		out = append(out, map[string]string{"name": h.Name.ValueString(), "value": h.ValueWO.ValueString()})
	}
	return out
}

func (m *exportDestinationModel) body() map[string]any {
	b := map[string]any{"name": m.Name.ValueString(), "datasets": setStrings(m.Datasets), "sites": setOrNil(m.Sites), "tunnels": setOrNil(m.Tunnels),
		"gzip": m.Gzip.ValueBool()}
	if m.Type.ValueString() == "otlp" {
		b["sinkConfig"] = map[string]any{"protocol": m.Protocol.ValueString(), "encoding": m.Encoding.ValueString()}
	}
	return b
}

// putHeaders: a webhook takes one authHeader, otlp a list; none is null (which an update clears and a create doesn't take).
func (m *exportDestinationModel) putHeaders(b map[string]any, headers []map[string]string) {
	key, one := "headers", false
	if m.Type.ValueString() == "webhook" {
		key, one = "authHeader", true
	}
	switch {
	case len(headers) == 0:
		b[key] = nil
	case one:
		b[key] = headers[0]
	default:
		b[key] = headers
	}
}

func (m *exportDestinationModel) fromView(org string, v exportDestinationView) {
	m.Organization, m.Slug, m.ID = types.StringValue(org), types.StringValue(v.Slug), types.StringValue(org+"/"+v.Slug)
	m.Name, m.Type, m.Host = types.StringValue(v.Name), types.StringValue(v.Type), types.StringValue(v.Host)
	m.Datasets, m.Sites, m.Tunnels = stringSet(v.Datasets), types.SetNull(types.StringType), types.SetNull(types.StringType)
	if v.Sites != nil {
		m.Sites = stringSet(v.Sites)
	}
	if v.Tunnels != nil {
		m.Tunnels = stringSet(v.Tunnels)
	}
	m.Protocol, m.Encoding = optString(v.Protocol), optString(v.Encoding)
	m.Gzip, m.Paused = types.BoolValue(v.Gzip), types.BoolValue(v.Status == "paused")
	names := v.HeaderNames
	if v.AuthHeaderName != nil {
		names = []string{*v.AuthHeaderName}
	}
	m.Headers = types.ListNull(exportHeaderType)
	if len(names) > 0 {
		values := []attr.Value{}
		for _, n := range names {
			values = append(values, types.ObjectValueMust(exportHeaderType.AttrTypes, map[string]attr.Value{"name": types.StringValue(n), "value_wo": types.StringNull()}))
		}
		m.Headers = types.ListValueMust(exportHeaderType, values)
	}
	m.URLWO = types.StringNull()
}

func (r *exportDestinationResource) path(org string, slug ...string) string {
	return client.Path(append([]string{"api", org, "export-destinations"}, slug...)...)
}

func (r *exportDestinationResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan, cfg exportDestinationModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	org := plan.Organization.ValueString()
	body := plan.body()
	body["type"], body["url"] = plan.Type.ValueString(), cfg.URLWO.ValueString()
	if s := plan.Slug.ValueString(); !plan.Slug.IsUnknown() && s != "" {
		body["slug"] = s
	}
	if h := headersInput(ctx, cfg.Headers, &resp.Diagnostics); len(h) > 0 {
		plan.putHeaders(body, h)
	}
	if resp.Diagnostics.HasError() {
		return
	}
	var out exportDestinationEnvelope
	if err := r.data.client.Do(ctx, http.MethodPost, r.path(org), nil, body, &out); err != nil {
		addError(&resp.Diagnostics, "Could not create the export destination", err)
		return
	}
	save := func() {
		plan.fromView(org, out.ExportDestination)
		resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
		resp.Diagnostics.Append(keepVersion(ctx, resp.Private, out.ExportDestination.UpdatedAt)...)
		resp.Diagnostics.Append(resp.Identity.Set(ctx, entityIdentity(org, out.ExportDestination.Slug))...)
	}
	pause := plan.Paused.ValueBool()
	if pause {
		// A create starts deliveries, the first within 5 minutes: paused right after.
		var paused exportDestinationEnvelope
		err := r.data.client.Do(ctx, http.MethodPatch, r.path(org, out.ExportDestination.Slug), nil, map[string]any{"status": "paused"}, &paused)
		if err != nil {
			save()
			addError(&resp.Diagnostics, "The export destination was created, but could not be paused (it is active)", err)
			return
		}
		out = paused
	}
	save()
}

func (r *exportDestinationResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state exportDestinationModel
	if resp.Diagnostics.Append(req.State.Get(ctx, &state)...); resp.Diagnostics.HasError() {
		return
	}
	org, slug := state.Organization.ValueString(), state.Slug.ValueString()
	var out exportDestinationEnvelope
	err := r.data.client.Do(ctx, http.MethodGet, r.path(org, slug), nil, nil, &out)
	if client.IsNotFound(err) {
		if err = goneOrError(ctx, r.data.client, org, "export-destinations", err); err == nil {
			removeGone(ctx, resp, map[string]string{"organization": org, "slug": slug})
			return
		}
	}
	if err != nil {
		addError(&resp.Diagnostics, "Could not read the export destination", err)
		return
	}
	if out.ExportDestination.Status == "failing" {
		resp.Diagnostics.AddWarning("The export destination "+slug+" is failing", "AuthProxy stopped delivering to "+out.ExportDestination.Host+
			" after 24 hours of failures. Fix the endpoint, then resume it in the dashboard; it goes on where it stopped.")
	}
	state.fromView(org, out.ExportDestination)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
	resp.Diagnostics.Append(keepVersion(ctx, resp.Private, out.ExportDestination.UpdatedAt)...)
	resp.Diagnostics.Append(resp.Identity.Set(ctx, entityIdentity(org, slug))...)
}

func (r *exportDestinationResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state, cfg exportDestinationModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	org, slug := plan.Organization.ValueString(), plan.Slug.ValueString()
	body := plan.body()
	moved := exportHost(cfg.URLWO.ValueString()) != state.Host.ValueString()
	if moved || !plan.URLWOVersion.Equal(state.URLWOVersion) || !plan.Protocol.Equal(state.Protocol) {
		body["url"] = cfg.URLWO.ValueString()
	}
	if moved || !plan.HeadersWOVersion.Equal(state.HeadersWOVersion) || strings.Join(headerNames(plan.Headers), "\n") != strings.Join(headerNames(state.Headers), "\n") {
		plan.putHeaders(body, headersInput(ctx, cfg.Headers, &resp.Diagnostics))
	}
	if !plan.Paused.Equal(state.Paused) {
		body["status"] = map[bool]string{true: "paused", false: "active"}[plan.Paused.ValueBool()]
	}
	const action = "Could not update the export destination"
	err := expectVersion(ctx, req.Private, body)
	if resp.Diagnostics.HasError() {
		return
	}
	var out exportDestinationEnvelope
	if err == nil {
		err = r.data.client.Do(ctx, http.MethodPatch, r.path(org, slug), nil, body, &out)
	}
	if err != nil {
		addError(&resp.Diagnostics, action, err)
		return
	}
	plan.fromView(org, out.ExportDestination)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
	resp.Diagnostics.Append(keepVersion(ctx, resp.Private, out.ExportDestination.UpdatedAt)...)
	resp.Diagnostics.Append(resp.Identity.Set(ctx, entityIdentity(org, slug))...)
}

func (r *exportDestinationResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state exportDestinationModel
	if resp.Diagnostics.Append(req.State.Get(ctx, &state)...); resp.Diagnostics.HasError() {
		return
	}
	org, slug := state.Organization.ValueString(), state.Slug.ValueString()
	err := r.data.client.Do(ctx, http.MethodDelete, r.path(org, slug), url.Values{"confirm": {slug}}, nil, nil)
	if client.IsNotFound(err) {
		err = goneOrError(ctx, r.data.client, org, "export-destinations", err)
	}
	if err != nil {
		addError(&resp.Diagnostics, "Could not delete the export destination", err)
	}
}

func (r *exportDestinationResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	importEntity(ctx, req, resp)
}
