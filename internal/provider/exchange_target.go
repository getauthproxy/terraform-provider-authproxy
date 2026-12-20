package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"
)

// The token exchange target (ADR-033, the server's tokenExchangeTargetSchema), shared by authproxy_mcp_server
// (`auth_type = "token_exchange"`) and authproxy_site_backend_auth (`method = "token_exchange"`). `receiver` names who
// gets the token in the descriptions ("upstream", "backend").

func exchangeTargetAttribute(description, receiver string) schema.SingleNestedAttribute {
	return schema.SingleNestedAttribute{Optional: true,
		MarkdownDescription: description,
		Attributes: map[string]schema.Attribute{
			"identity_provider": schema.StringAttribute{Required: true, Validators: []validator.String{slugValue()},
				MarkdownDescription: "The organization's OIDC identity provider (its slug) that exchanges the token."},
			"subject": schema.StringAttribute{Required: true, Validators: []validator.String{oneOf("idp_token", "authproxy_jwt")},
				MarkdownDescription: "What is exchanged: `idp_token` (the user's IdP token; the provider must keep them) or `authproxy_jwt`."},
			"profile": schema.StringAttribute{Required: true, Validators: []validator.String{oneOf("rfc8693", "entra_obo", "jwt_bearer")},
				MarkdownDescription: "`rfc8693`, `entra_obo` (needs `idp_token` and `scope`) or `jwt_bearer` (needs `authproxy_jwt`)."},
			"audience": schema.StringAttribute{Optional: true, Validators: []validator.String{trimmedText(1, 512)},
				MarkdownDescription: "The token's audience. One of `audience`, `resource`, `scope` is required."},
			"resource": schema.ListAttribute{ElementType: types.StringType, Optional: true,
				Validators:          []validator.List{eachString{rule: absoluteURI(), min: 1, max: 5}},
				MarkdownDescription: "Resource indicators (absolute URIs, 1 to 5)."},
			"scope": schema.StringAttribute{Optional: true, Validators: []validator.String{trimmedText(1, 1024)},
				MarkdownDescription: "Scopes asked for, space-separated."},
			"requested_token_type": schema.StringAttribute{Optional: true, Validators: []validator.String{oneOf("access_token", "jwt")},
				MarkdownDescription: "`access_token` or `jwt`."},
			"subject_token_type": schema.StringAttribute{Optional: true, Validators: []validator.String{absoluteURI()},
				MarkdownDescription: "`authproxy_jwt` with `rfc8693` only: the subject token type URI."},
			"subject_audience": schema.StringAttribute{Optional: true, Validators: []validator.String{trimmedText(1, 512)},
				MarkdownDescription: "`authproxy_jwt` only: the subject JWT's audience (the IdP's issuer when not set)."},
			"header_name": schema.StringAttribute{Optional: true, Validators: []validator.String{tokenHeaderName()},
				MarkdownDescription: "The header the " + receiver + " receives the token in (`Authorization: Bearer …` when not set)."},
		}}
}

// exchangeTargetBody: the API input of a planned target (the optional fields only when set).
func exchangeTargetBody(ctx context.Context, o types.Object) (map[string]any, diag.Diagnostics) {
	var te exchangeTargetModel
	diags := o.As(ctx, &te, basetypes.ObjectAsOptions{})
	t := map[string]any{"identityProvider": te.IdentityProvider.ValueString(), "subject": te.Subject.ValueString(), "profile": te.Profile.ValueString()}
	for k, v := range map[string]types.String{"audience": te.Audience, "scope": te.Scope, "requestedTokenType": te.RequestedTokenType,
		"subjectTokenType": te.SubjectTokenType, "subjectAudience": te.SubjectAudience, "headerName": te.HeaderName} {
		if isKnown(v) {
			t[k] = v.ValueString()
		}
	}
	if isKnown(te.Resource) {
		t["resource"] = listStrings(te.Resource)
	}
	return t, diags
}

// exchangeTargetValue: the target as AuthProxy holds it.
func exchangeTargetValue(te *exchangeTargetView) types.Object {
	resource := types.ListNull(types.StringType)
	if te.Resource != nil {
		resource = stringList(te.Resource)
	}
	return types.ObjectValueMust(exchangeTargetAttrTypes, map[string]attr.Value{
		"identity_provider": types.StringValue(te.IdentityProvider), "subject": types.StringValue(te.Subject),
		"profile": types.StringValue(te.Profile), "audience": optStr(te.Audience), "resource": resource,
		"scope": optStr(te.Scope), "requested_token_type": optStr(te.RequestedTokenType),
		"subject_token_type": optStr(te.SubjectTokenType), "subject_audience": optStr(te.SubjectAudience),
		"header_name": optStr(te.HeaderName)})
}
