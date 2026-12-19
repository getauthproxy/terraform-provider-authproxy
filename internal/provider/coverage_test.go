package provider

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource"
)

// notYet: x-resources types the provider doesn't implement yet (ADR-067 §16). Remove an entry with the PR that adds it.
var notYet = map[string]string{
	"site": "§16 #10",
}

// xResources: the `x-resources` section of the dashboard's OpenAPI document (ADR-067 §5), kept whole in
// testdata/x-resources.json so a changed operation (an added `sites_update_*`, a renamed op, a new attachment key) is
// noticed, not only a new type. Only `type` is read here; the contract test compares the whole object.
type xResources struct {
	Resources []struct {
		Type string `json:"type"`
	} `json:"resources"`
	Attachments []struct {
		Type      string   `json:"type"`
		Attach    string   `json:"attach"`
		Detach    string   `json:"detach"`
		Key       []string `json:"key"`
		SiteField string   `json:"siteField"`
		Position  string   `json:"position"`
	} `json:"attachments"`
}

func (x xResources) types() []string {
	out := []string{}
	for _, r := range x.Resources {
		out = append(out, r.Type)
	}
	for _, a := range x.Attachments {
		out = append(out, a.Type)
	}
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

func snapshotRaw(t *testing.T) []byte {
	raw, err := os.ReadFile(filepath.Join("testdata", "x-resources.json"))
	must(t, err)
	return raw
}

func snapshot(t *testing.T) xResources {
	var x xResources
	must(t, json.Unmarshal(snapshotRaw(t), &x))
	if len(x.Resources) == 0 || len(x.Attachments) == 0 {
		t.Fatal("testdata/x-resources.json has no resources or attachments")
	}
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

// Contract mode: the snapshot is the dashboard's whole `x-resources` object (every resource's and attachment's
// operations and keys), compared structurally. A resource added to the registry, or an operation added, renamed or
// moved, fails here until the snapshot is refreshed and the provider follows. Named EndToEnd so the monorepo's
// `make test-terraform-provider` (`go test -run EndToEnd`) runs it.
func TestEndToEndRegistryResourcesSnapshotIsCurrent(t *testing.T) {
	h := newHarness(t)
	if !h.contract {
		t.Skip("contract mode only: compares the snapshot with the dashboard's document")
	}
	code, doc := h.call("GET", "/api/_manifest", nil)
	if code != 200 {
		t.Fatalf("GET /api/_manifest: %d", code)
	}
	live, ok := doc["x-resources"]
	if !ok || live == nil {
		t.Fatal("the dashboard's document has no x-resources")
	}
	var want any
	must(t, json.Unmarshal(snapshotRaw(t), &want))
	if !reflect.DeepEqual(live, want) {
		got, _ := json.MarshalIndent(live, "", "  ")
		t.Fatalf("x-resources changed: replace testdata/x-resources.json with the dashboard's (then implement or list in notYet):\n%s", got)
	}
}

// Each attachment kind matches its x-resources entry: the key, where sites_get shows it, and the attach / detach
// operations (sites_attach_<x> at sites/<site>/<segment>/attach). The entry's `position` describes the API; the
// provider doesn't manage it (ADR-067 §16 "Attachment order"), so it isn't compared.
func TestAttachmentKindsMatchTheRegistry(t *testing.T) {
	byType := map[string]attachmentKind{}
	for _, k := range attachmentKinds {
		byType[k.typeName] = k
	}
	for _, a := range snapshot(t).Attachments {
		k, ok := byType[a.Type]
		if !ok {
			t.Errorf("%s: no attachmentKind", a.Type)
			continue
		}
		suffix := strings.TrimPrefix(a.Type, "site_")
		if len(a.Key) != 1 || a.Key[0] != k.keyInput || a.SiteField != k.siteField ||
			a.Attach != "sites_attach_"+suffix || a.Detach != "sites_detach_"+suffix {
			t.Errorf("%s: registry %+v, kind %+v", a.Type, a, k)
		}
		delete(byType, a.Type)
	}
	for typ := range byType {
		t.Errorf("attachmentKind %s isn't in x-resources", typ)
	}
}
