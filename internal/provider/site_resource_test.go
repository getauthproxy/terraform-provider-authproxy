package provider

import (
	"net/http"
	"reflect"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// baseSite: a web site as AuthProxy creates it (the defaults).
func baseSite() siteModel {
	m := siteModel{}
	m.fromView("acme", siteView{ID: "id1", Name: "Admin", Slug: "admin", Subdomain: "admin", SiteType: "web",
		BackendURL: ptr("https://b.example.com"), SessionRefresh: true, Enabled: true, CimdEnabled: true, DcrEnabled: true,
		CodeMode: "off", BackendAuthMethod: "shared_secret", IdentityAssertionMethod: "none"})
	return m
}

func ptr[T any](v T) *T { return &v }

// everythingChanged: a plan that differs from the current site in every setting authproxy_site writes.
func everythingChanged() (siteModel, siteModel) {
	cur := baseSite()
	plan := baseSite()
	plan.SiteType = types.StringValue("mcp")
	plan.Tunnel = types.ObjectValueMust(siteTunnelAttrTypes, map[string]attr.Value{"local_url_hint": types.StringValue("http://localhost:3000")})
	plan.BackendURL = types.StringValue("https://new.example.com")
	plan.SessionDuration = types.Int64Value(3600)
	plan.CimdAllowedHosts = stringSet([]string{"clients.example.com"})
	plan.PathRules = types.ListValueMust(pathRuleObjectType, []attr.Value{types.ObjectValueMust(pathRuleAttrTypes, map[string]attr.Value{
		"path": types.StringValue("/health"), "action": types.StringValue("public"), "methods": types.SetNull(types.StringType),
		"policies": types.SetNull(types.StringType), "ip": types.ObjectNull(requestListAttrTypes), "country": types.ObjectNull(requestListAttrTypes)})})
	plan.IdentityAssertion = types.ObjectValueMust(identityAssertionAttrTypes, map[string]attr.Value{
		"method": types.StringValue("signed_jwt"), "header_name": types.StringNull(), "audience": types.StringValue("api://b"),
		"ttl_seconds": types.Int64Value(60), "algorithm": types.StringNull()})
	plan.App = types.StringValue("grafana")
	plan.AppAddress = types.StringValue("site")
	plan.AccessRequests = types.BoolValue(true)
	plan.IDJag = types.BoolValue(true)
	plan.McpApps = types.BoolValue(true)
	plan.Enabled = types.BoolValue(false)
	return plan, cur
}

func segments(ws []siteWrite) []string {
	out := []string{}
	for _, w := range ws {
		out = append(out, w.segment)
	}
	return out
}

func TestSiteWritesAreOrderedAndOnlyWhatChanged(t *testing.T) {
	r := &siteResource{}
	if got := r.writes(baseSite(), baseSite()); len(got) != 0 {
		t.Fatalf("no change, no write: %v", segments(got))
	}
	plan, cur := everythingChanged()
	// Turned off: first (the site stops serving before anything changes); turned on: last.
	want := []string{"enabled", "type", "tunnel", "app", "app-address", "path-rules", "session", "client-registration", "identity-assertion", "access-requests", "id-jag", "mcp-apps"}
	if got := segments(r.writes(plan, cur)); !reflect.DeepEqual(got, want) {
		t.Fatalf("order:\n got %v\nwant %v", got, want)
	}
	plan.Enabled, cur.Enabled = types.BoolValue(true), types.BoolValue(false)
	want = append(want[1:], "enabled")
	if got := segments(r.writes(plan, cur)); !reflect.DeepEqual(got, want) {
		t.Fatalf("order (turned on):\n got %v\nwant %v", got, want)
	}
	// One setting: one write, with the whole group (a session write sends all four fields; attributeMaxAge null).
	plan = baseSite()
	plan.SessionRefresh = types.BoolValue(false)
	ws := r.writes(plan, baseSite())
	if len(ws) != 1 || ws[0].method != http.MethodPatch || !reflect.DeepEqual(ws[0].body, map[string]any{
		"sessionDuration": int64(86400), "sessionRefresh": false, "sessionMaxLifetime": int64(604800), "attributeMaxAge": nil}) {
		t.Fatalf("session: %+v", ws)
	}
	// attribute_max_age alone is a session write.
	plan = baseSite()
	plan.AttributeMaxAge = types.Int64Value(900)
	if ws := r.writes(plan, baseSite()); len(ws) != 1 || ws[0].segment != "session" || ws[0].body["attributeMaxAge"] != int64(900) {
		t.Fatalf("attribute_max_age: %+v", ws)
	}
	// enabled is a POST.
	plan = baseSite()
	plan.Enabled = types.BoolValue(false)
	if ws := r.writes(plan, baseSite()); len(ws) != 1 || ws[0].method != http.MethodPost || ws[0].body["enabled"] != false {
		t.Fatalf("enabled: %+v", ws)
	}
	// Left to AuthProxy (unknown or unset Optional+Computed values): nothing written.
	plan = baseSite()
	plan.SiteType = types.StringUnknown()
	plan.BackendURL = types.StringUnknown()
	plan.IdentityAssertion = types.ObjectUnknown(identityAssertionAttrTypes)
	if ws := r.writes(plan, baseSite()); len(ws) != 0 {
		t.Fatalf("unknown values: %v", segments(ws))
	}
}

func TestSiteTunnelAndBackendWrites(t *testing.T) {
	r := &siteResource{}
	tunnel := func(hint attr.Value) types.Object {
		return types.ObjectValueMust(siteTunnelAttrTypes, map[string]attr.Value{"local_url_hint": hint})
	}
	// A public site moves to the tunnel: enable, with the hint (null when not set).
	plan := baseSite()
	plan.Tunnel = tunnel(types.StringNull())
	if ws := r.writes(plan, baseSite()); len(ws) != 1 || ws[0].segment != "tunnel" || !reflect.DeepEqual(ws[0].body, map[string]any{"enable": true, "localUrlHint": nil}) {
		t.Fatalf("enable: %+v", ws)
	}
	// A tunnel site: only a hint change is written.
	cur := baseSite()
	cur.Tunnel = tunnel(types.StringValue("http://localhost:3000"))
	plan = cur
	if ws := r.writes(plan, cur); len(ws) != 0 {
		t.Fatalf("same hint: %v", segments(ws))
	}
	plan.Tunnel = tunnel(types.StringValue("http://localhost:4000"))
	if ws := r.writes(plan, cur); len(ws) != 1 || !reflect.DeepEqual(ws[0].body, map[string]any{"localUrlHint": "http://localhost:4000"}) {
		t.Fatalf("hint: %+v", ws)
	}
	// Back to a public backend: the backend write, even with the same URL as before.
	plan = cur
	plan.Tunnel = types.ObjectNull(siteTunnelAttrTypes)
	plan.BackendURL = types.StringValue("https://b.example.com")
	if ws := r.writes(plan, cur); len(ws) != 1 || ws[0].segment != "backend" {
		t.Fatalf("back to public: %+v", ws)
	}
}
