package provider

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// notYet: x-resources types the provider doesn't implement yet (ADR-067 §16). Remove an entry with the PR that adds it.
var notYet = map[string]string{
	"export_destination":                "the next pull requests",
	"connection_provider":               "the next pull requests",
	"service_account_workload_identity": "the next pull requests",
}

// siteWrites: what authproxy_site does with each of the site's x-resources updates: the URL segment it writes, or why
// not (yet). A new sites_update_* in the registry fails TestSiteWritesCoverTheRegistry until it is placed here.
var siteWrites = map[string]string{
	"sites_update_type":                "type",
	"sites_update_backend":             "backend",
	"sites_update_tunnel":              "tunnel",
	"sites_update_session":             "session",
	"sites_update_client_registration": "client-registration",
	"sites_update_identity_assertion":  "identity-assertion",
	"sites_update_access_requests":     "access-requests",
	"sites_update_id_jag":              "id-jag",
	"sites_update_mcp_apps":            "mcp-apps",
	"sites_set_enabled":                "enabled",
	"sites_update_backend_auth":        "elsewhere: authproxy_site_backend_auth writes backend-auth (it can depend on an identity provider attachment)",
	"sites_update_code_mode":           "elsewhere: authproxy_site_code_mode writes code-mode (it depends on an MCP server attachment)",
	"sites_update_path_rules":          "path-rules",
	"sites_update_app":                 "app",
	"sites_update_app_address":         "app-address",
	"sites_update_mcp_tool_guard":      "elsewhere: authproxy_site_mcp_server writes mcp-servers/tool-guard (keyed by the attachment)",
	"sites_update_mcp_events":          "elsewhere: authproxy_site_mcp_server writes mcp-servers/events (keyed by the attachment)",
	"sites_update_mcp_guardrails":      "elsewhere: authproxy_site_mcp_guardrails writes mcp-servers/guardrails (it depends on an MCP server attachment)",
	"sites_update_event_webhooks":      "elsewhere: authproxy_site_event_webhooks writes event-webhooks",
	"sites_update_branding":            "elsewhere: authproxy_site_branding writes branding",
	"sites_update_sign_in_page":        "elsewhere: authproxy_site_sign_in_page writes sign-in-page (the page must be deployed first)",
	"sites_update_mcp_tool_rules":      "elsewhere: authproxy_site_mcp_server writes mcp-servers/tool-rules (keyed by the attachment)",
}

// siteSettingTypes: the resources that are one of the site's x-resources updates, split from authproxy_site because
// AuthProxy checks them against the site's attachments (ADR-067 §16); not in x-resources themselves.
var siteSettingTypes = map[string]string{"site_backend_auth": "sites_update_backend_auth", "site_code_mode": "sites_update_code_mode",
	"site_branding": "sites_update_branding", "site_sign_in_page": "sites_update_sign_in_page", "site_event_webhooks": "sites_update_event_webhooks",
	"site_mcp_guardrails": "sites_update_mcp_guardrails"}

// helperTypes: resources with no write of their own in x-resources: they belong to another one.
var helperTypes = map[string]string{"site_custom_domain_activation": "site_custom_domain"}

// xResources: the `x-resources` section of the dashboard's OpenAPI document (ADR-067 §5), kept whole in
// testdata/x-resources.json so a changed operation (an added `sites_update_*`, a renamed op, a new attachment key) is
// noticed, not only a new type. Only `type` is read here; the contract test compares the whole object.
type xResources struct {
	Resources []struct {
		Type   string   `json:"type"`
		Update []string `json:"update"`
	} `json:"resources"`
	Attachments []struct {
		Type      string   `json:"type"`
		Attach    string   `json:"attach"`
		Detach    string   `json:"detach"`
		Key       []string `json:"key"`
		SiteField string   `json:"siteField"`
		Position  string   `json:"position"`
	} `json:"attachments"`
	// Children: what belongs to one resource without being an attached entity.
	Children []struct {
		Type string `json:"type"`
	} `json:"children"`
}

func (x xResources) types() []string {
	out := []string{}
	for _, r := range x.Resources {
		out = append(out, r.Type)
	}
	for _, a := range x.Attachments {
		out = append(out, a.Type)
	}
	for _, c := range x.Children {
		out = append(out, c.Type)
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
	var siteOps []string
	for _, r := range snapshot(t).Resources {
		if r.Type == "site" {
			siteOps = r.Update
		}
	}
	for typ := range impl {
		if op, ok := siteSettingTypes[typ]; ok && slices.Contains(siteOps, op) {
			continue // one of the site's updates, as its own resource (provider side, ADR-067 §16)
		}
		if !known[typ] && !known[helperTypes[typ]] {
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

// Every update the registry lists for `site` is placed in siteWrites, and the segments listed there are the ones the
// resource writes (checked against writes() for a plan that changes everything).
func TestSiteWritesCoverTheRegistry(t *testing.T) {
	var ops []string
	for _, r := range snapshot(t).Resources {
		if r.Type == "site" {
			ops = r.Update
		}
	}
	if len(ops) == 0 {
		t.Fatal("no site updates in the snapshot")
	}
	seen := map[string]bool{}
	for _, op := range ops {
		seen[op] = true
		if _, ok := siteWrites[op]; !ok {
			t.Errorf("%s: not placed in siteWrites", op)
		}
	}
	for op := range siteWrites {
		if !seen[op] {
			t.Errorf("%s: in siteWrites but not in x-resources", op)
		}
	}
	want := map[string]bool{}
	for _, seg := range siteWrites {
		if !strings.HasPrefix(seg, "later") && !strings.HasPrefix(seg, "elsewhere") {
			want[seg] = true
		}
	}
	got := map[string]bool{}
	for _, w := range (&siteResource{}).writes(everythingChanged()) {
		got[w.segment] = true
	}
	// The tunnel and the backend are alternatives: a second plan covers the backend.
	plan, cur := everythingChanged()
	plan.Tunnel = types.ObjectNull(siteTunnelAttrTypes)
	for _, w := range (&siteResource{}).writes(plan, cur) {
		got[w.segment] = true
	}
	for seg := range want {
		if !got[seg] {
			t.Errorf("siteWrites says %q, but writes() never sends it", seg)
		}
	}
	for seg := range got {
		if !want[seg] {
			t.Errorf("writes() sends %q, which siteWrites doesn't list", seg)
		}
	}
}

// elsewhereRE: "elsewhere: authproxy_<type> writes <segment>" in siteWrites.
var elsewhereRE = regexp.MustCompile(`^elsewhere: (authproxy_site_[a-z_]+) writes ([a-z/-]+)\b`)

// The site settings that are their own resources (ADR-067 §16) write the segment siteWrites names for them.
func TestSiteSettingResourcesWriteTheirSegment(t *testing.T) {
	segments := map[string]string{}
	for _, r := range []*siteSettingBase{&newSiteBackendAuthResource().(*siteBackendAuthResource).siteSettingBase,
		&newSiteCodeModeResource().(*siteCodeModeResource).siteSettingBase, &newSiteBrandingResource().(*siteBrandingResource).siteSettingBase,
		&newSiteSignInPageResource().(*siteSignInPageResource).siteSettingBase, &newSiteEventWebhooksResource().(*siteEventWebhooksResource).siteSettingBase} {
		segments["authproxy_"+r.typeName] = r.segment
	}
	found := 0
	for op, says := range siteWrites {
		m := elsewhereRE.FindStringSubmatch(says)
		if m == nil {
			continue
		}
		typ, seg := m[1], m[2]
		if got, ok := segments[typ]; ok {
			found++
			if got != seg {
				t.Errorf("%s: siteWrites says %s writes %q, it writes %q", op, typ, seg, got)
			}
		}
	}
	if found != len(segments) {
		t.Errorf("siteWrites places %d of the %d site setting resources", found, len(segments))
	}
}
