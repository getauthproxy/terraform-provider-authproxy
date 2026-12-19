package provider

import (
	"context"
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
