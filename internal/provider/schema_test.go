package provider

import (
	"context"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
)

// The secret attributes are write-only and sensitive: never in state, never printed.
func TestSecretAttributesAreWriteOnlyAndSensitive(t *testing.T) {
	resp := &resource.SchemaResponse{}
	newIdentityProviderResource().Schema(context.Background(), resource.SchemaRequest{}, resp)
	a, ok := resp.Schema.Attributes["client_secret_wo"].(schema.StringAttribute)
	if !ok || !a.WriteOnly || !a.Sensitive || a.Computed {
		t.Fatalf("client_secret_wo: %+v", a)
	}
}

// Every attribute is documented; only the secret is write-only or sensitive; what AuthProxy assigns is computed only;
// organization and slug replace the provider.
func TestIdentityProviderSchemaShape(t *testing.T) {
	resp := &resource.SchemaResponse{}
	newIdentityProviderResource().Schema(context.Background(), resource.SchemaRequest{}, resp)
	computedOnly := map[string]bool{"id": true, "identity_provider_id": true, "redirect_uri": true,
		"backchannel_logout_uri": true, "post_logout_redirect_uri": true}
	for name, a := range resp.Schema.Attributes {
		if a.GetMarkdownDescription() == "" {
			t.Errorf("%s: no description", name)
		}
		if (a.IsWriteOnly() || a.IsSensitive()) != (name == "client_secret_wo") {
			t.Errorf("%s: write-only %v, sensitive %v", name, a.IsWriteOnly(), a.IsSensitive())
		}
		if computedOnly[name] && (!a.IsComputed() || a.IsOptional() || a.IsRequired()) {
			t.Errorf("%s: must be computed only", name)
		}
		delete(computedOnly, name)
	}
	if len(computedOnly) != 0 {
		t.Errorf("missing: %v", computedOnly)
	}
	for _, name := range []string{"organization", "slug"} {
		a := resp.Schema.Attributes[name].(schema.StringAttribute)
		replaces := false
		for _, m := range a.PlanModifiers {
			if strings.Contains(m.Description(context.Background()), "destroy and recreate") {
				replaces = true
			}
		}
		if !replaces {
			t.Errorf("%s: a change must replace the provider", name)
		}
	}
	if v := resp.Schema.Attributes["client_secret_wo_version"]; v.IsWriteOnly() || !v.IsOptional() {
		t.Errorf("client_secret_wo_version: a plain optional number, kept in state")
	}
}

// The token-exchange client secret is write-only and sensitive too, inside a block that is optional and never computed
// (so an absent block stays absent: not managed).
func TestIdentityProviderTokenExchangeSchema(t *testing.T) {
	resp := &resource.SchemaResponse{}
	newIdentityProviderResource().Schema(context.Background(), resource.SchemaRequest{}, resp)
	block, ok := resp.Schema.Attributes["token_exchange"].(schema.SingleNestedAttribute)
	if !ok || !block.Optional || block.Computed || block.Default != nil {
		t.Fatalf("token_exchange: %+v", block)
	}
	for name, a := range block.Attributes {
		if (a.IsWriteOnly() || a.IsSensitive()) != (name == "exchange_client_secret_wo") {
			t.Errorf("%s: write-only %v, sensitive %v", name, a.IsWriteOnly(), a.IsSensitive())
		}
		if a.GetMarkdownDescription() == "" {
			t.Errorf("%s: no description", name)
		}
	}
	if len(block.Attributes) != len(tokenExchangeAttrTypes) {
		t.Errorf("the attribute types (%d) must match the schema (%d)", len(tokenExchangeAttrTypes), len(block.Attributes))
	}
}

// authproxy_mcp_server: every attribute documented; only token_wo is write-only or sensitive; what AuthProxy assigns is
// computed only; kind, organization and slug replace the server.
func TestMCPServerSchemaShape(t *testing.T) {
	resp := &resource.SchemaResponse{}
	newMCPServerResource().Schema(context.Background(), resource.SchemaRequest{}, resp)
	for name, a := range resp.Schema.Attributes {
		if a.GetMarkdownDescription() == "" {
			t.Errorf("%s: no description", name)
		}
		if (a.IsWriteOnly() || a.IsSensitive()) != (name == "token_wo") {
			t.Errorf("%s: write-only %v, sensitive %v", name, a.IsWriteOnly(), a.IsSensitive())
		}
	}
	for _, name := range []string{"id", "mcp_server_id"} {
		if a := resp.Schema.Attributes[name]; !a.IsComputed() || a.IsOptional() || a.IsRequired() {
			t.Errorf("%s: must be computed only", name)
		}
	}
	for _, name := range []string{"organization", "slug", "kind"} {
		replaces := false
		for _, m := range resp.Schema.Attributes[name].(schema.StringAttribute).PlanModifiers {
			if strings.Contains(m.Description(context.Background()), "destroy and recreate") {
				replaces = true
			}
		}
		if !replaces {
			t.Errorf("%s: a change must replace the server", name)
		}
	}
	if v := resp.Schema.Attributes["token_wo_version"]; v.IsWriteOnly() || !v.IsOptional() {
		t.Errorf("token_wo_version: a plain optional number, kept in state")
	}
}
