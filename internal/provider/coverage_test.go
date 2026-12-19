package provider

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource"
)

// notYet: x-resources types the provider doesn't implement yet (ADR-067 §16). Remove an entry with the PR that adds it.
var notYet = map[string]string{
	"site":                        "§16 #10",
	"rate_limit_policy":           "§16 #6",
	"mcp_server":                  "§16 #7",
	"registered_client":           "§16 #8",
	"site_identity_provider":      "§16 #9",
	"site_access_policy":          "§16 #9",
	"site_service_account":        "§16 #9",
	"site_mcp_server":             "§16 #9",
	"site_rate_limit_policy":      "§16 #9",
	"site_tool_rate_limit_policy": "§16 #9",
	"site_registered_client":      "§16 #9",
}

type xResources struct {
	Resources   []string `json:"resources"`
	Attachments []string `json:"attachments"`
}

func (x xResources) types() []string {
	out := append(append([]string{}, x.Resources...), x.Attachments...)
	sort.Strings(out)
	return out
}

// implementedTypes: the provider's resource types without the `authproxy_` prefix.
func implementedTypes() map[string]bool {
	out := map[string]bool{}
	for _, f := range New("test")().Resources(context.Background()) {
		resp := &resource.MetadataResponse{}
		f().Metadata(context.Background(), resource.MetadataRequest{ProviderTypeName: "authproxy"}, resp)
		out[resp.TypeName[len("authproxy_"):]] = true
	}
	return out
}

func snapshot(t *testing.T) xResources {
	raw, err := os.ReadFile(filepath.Join("testdata", "x-resources.json"))
	must(t, err)
	var x xResources
	must(t, json.Unmarshal(raw, &x))
	return x
}

// Every resource AuthProxy's registry describes (`x-resources`, ADR-067 §5) is implemented, or listed in notYet; and
// nothing in notYet is implemented already (the list shrinks with each resource PR).
func TestEveryRegistryResourceIsCoveredOrNotYet(t *testing.T) {
	impl := implementedTypes()
	known := map[string]bool{}
	for _, typ := range snapshot(t).types() {
		known[typ] = true
		_, pending := notYet[typ]
		switch {
		case impl[typ] && pending:
			t.Errorf("%s is implemented: remove it from notYet", typ)
		case !impl[typ] && !pending:
			t.Errorf("%s is in x-resources but neither implemented nor in notYet", typ)
		}
	}
	for typ := range impl {
		if !known[typ] {
			t.Errorf("authproxy_%s isn't in x-resources: is the snapshot stale?", typ)
		}
	}
	for typ := range notYet {
		if !known[typ] {
			t.Errorf("notYet lists %s, which x-resources doesn't have", typ)
		}
	}
}

// Contract mode: the snapshot is the dashboard's `x-resources`, so a resource added to the registry fails here until
// the provider implements it or lists it in notYet.
func TestRegistryResourcesSnapshotIsCurrent(t *testing.T) {
	h := newHarness(t)
	if !h.contract {
		t.Skip("contract mode only: compares the snapshot with the dashboard's document")
	}
	code, doc := h.call("GET", "/api/_manifest", nil)
	if code != 200 {
		t.Fatalf("GET /api/_manifest: %d", code)
	}
	raw, _ := json.Marshal(doc["x-resources"])
	var live struct {
		Resources   []struct{ Type string } `json:"resources"`
		Attachments []struct{ Type string } `json:"attachments"`
	}
	must(t, json.Unmarshal(raw, &live))
	var x xResources
	for _, r := range live.Resources {
		x.Resources = append(x.Resources, r.Type)
	}
	for _, a := range live.Attachments {
		x.Attachments = append(x.Attachments, a.Type)
	}
	got, want := x.types(), snapshot(t).types()
	if len(got) == 0 || len(got) != len(want) {
		t.Fatalf("x-resources %v, snapshot %v: update testdata/x-resources.json", got, want)
	}
	for i := range got {
		if got[i] != want[i] {
			t.Fatalf("x-resources %v, snapshot %v: update testdata/x-resources.json", got, want)
		}
	}
}
