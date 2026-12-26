// Package provider is the AuthProxy Terraform provider (ADR-067).
package provider

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/getauthproxy/terraform-provider-authproxy/internal/auth"
	"github.com/getauthproxy/terraform-provider-authproxy/internal/client"
)

var (
	profileRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
	slugRE    = regexp.MustCompile(`^[a-z0-9]$|^[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$`)
)

// validProfile is the CLI's rule (`store::valid_profile`): `true` and `false` are reserved there, so the CLI would refuse
// them with a usage error that reads like an old CLI.
func validProfile(p string) bool {
	return profileRE.MatchString(p) && p != "true" && p != "false"
}

// New returns the provider factory for providerserver.
func New(version string) func() provider.Provider {
	return func() provider.Provider { return &authproxyProvider{version: version} }
}

type authproxyProvider struct {
	version string
	// runner replaces the CLI process in tests.
	runner auth.Runner
}

type providerModel struct {
	Organization types.String `tfsdk:"organization"`
	Environment  types.String `tfsdk:"environment"`
	Profile      types.String `tfsdk:"profile"`
	CLIPath      types.String `tfsdk:"cli_path"`
}

// providerData is handed to every resource.
type providerData struct {
	client       *client.Client
	organization string
}

func (p *authproxyProvider) Metadata(_ context.Context, _ provider.MetadataRequest, resp *provider.MetadataResponse) {
	resp.TypeName = "authproxy"
	resp.Version = p.version
}

func (p *authproxyProvider) Schema(_ context.Context, _ provider.SchemaRequest, resp *provider.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Manage AuthProxy sites and organization entities as the signed-in person. " +
			"There is no token to configure: run `authproxy login` first, and the provider gets its access token " +
			"from the AuthProxy CLI (`authproxy auth print-access-token`).",
		Attributes: map[string]schema.Attribute{
			"organization": schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "The organization's slug, the default for every resource. Also `AUTHPROXY_ORGANIZATION`.",
			},
			"environment": schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "`prod` (default) or `staging`. Also `AUTHPROXY_ENV`, as for the CLI.",
			},
			"profile": schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "The CLI sign-in to use (`authproxy login --profile <name>`); `default` otherwise. Also `AUTHPROXY_PROFILE`.",
			},
			"cli_path": schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "The AuthProxy CLI to run, when it isn't `authproxy` on your PATH. Also `AUTHPROXY_CLI`.",
			},
		},
	}
}

// pick returns the configured value, else the environment variable, else the fallback.
func pick(v types.String, envVar, fallback string) string {
	if !v.IsNull() && !v.IsUnknown() && v.ValueString() != "" {
		return v.ValueString()
	}
	if e := os.Getenv(envVar); e != "" {
		return e
	}
	return fallback
}

func (p *authproxyProvider) Configure(ctx context.Context, req provider.ConfigureRequest, resp *provider.ConfigureResponse) {
	var cfg providerModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	env := pick(cfg.Environment, "AUTHPROXY_ENV", "prod")
	if env != "prod" && env != "staging" {
		resp.Diagnostics.AddError("Invalid environment", fmt.Sprintf("environment must be prod or staging, not %q.", env))
	}
	profile := pick(cfg.Profile, "AUTHPROXY_PROFILE", "default")
	if !validProfile(profile) {
		resp.Diagnostics.AddError("Invalid profile", fmt.Sprintf("profile %q: use 1-32 lowercase letters, digits, '_' or '-' (not true or false).", profile))
	}
	org := pick(cfg.Organization, "AUTHPROXY_ORGANIZATION", "")
	if org != "" && !slugRE.MatchString(org) {
		resp.Diagnostics.AddError("Invalid organization", fmt.Sprintf("organization %q is not an organization slug.", org))
	}
	if resp.Diagnostics.HasError() {
		return
	}
	source := &auth.Source{
		CLIPath:     pick(cfg.CLIPath, "AUTHPROXY_CLI", "authproxy"),
		Environment: env,
		Profile:     profile,
		Run:         p.runner,
	}
	// Ask the CLI now, so a missing sign-in fails `terraform plan` with what to do, not a later step.
	tok, err := source.Token(ctx)
	if err != nil {
		addError(&resp.Diagnostics, "Could not sign in to AuthProxy", err)
		return
	}
	data := &providerData{
		client:       client.New(source, userAgent(p.version, req.TerraformVersion, os.Getenv)),
		organization: org,
	}
	if err := checkOperations(ctx, data.client, tok.APIBase); err != nil {
		addError(&resp.Diagnostics, "AuthProxy doesn't match this provider version", err)
		return
	}
	resp.ResourceData = data
	resp.DataSourceData = data
}

func (p *authproxyProvider) Resources(context.Context) []func() resource.Resource {
	return append([]func() resource.Resource{newServiceAccountResource, newIdentityProviderResource, newAccessPolicyResource, newRateLimitPolicyResource, newMCPServerResource, newRegisteredClientResource, newSiteResource,
		newWorkloadIdentityResource, newExportDestinationResource, newConnectionProviderResource,
		newSiteBackendAuthResource, newSiteCodeModeResource, newSiteBrandingResource, newSiteSignInPageResource, newSiteEventWebhooksResource,
		newSiteGuardrailsResource, newSiteCustomDomainResource, newSiteDomainActivationResource}, attachmentResources()...)
}

func (p *authproxyProvider) DataSources(context.Context) []func() datasource.DataSource {
	return append([]func() datasource.DataSource{newOrganizationDataSource, newWorkloadPresetsDataSource, newServiceAccountTokensDataSource}, entityDataSources()...)
}

// addError turns a sign-in or API error into a diagnostic.
func addError(diags *diag.Diagnostics, action string, err error) {
	var authErr *auth.Error
	if errors.As(err, &authErr) {
		diags.AddError(authErr.Summary, authErr.Detail)
		return
	}
	if isChanged(err) {
		diags.AddError(action+": it changed meanwhile", changedDetail(err))
		return
	}
	diags.AddError(action, err.Error())
}
