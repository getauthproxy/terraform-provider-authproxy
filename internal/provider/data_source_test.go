package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	dschema "github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	rschema "github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// dataSourcesByType: the provider's data sources, by type name without the `authproxy_` prefix.
func dataSourcesByType(t *testing.T) map[string]datasource.DataSource {
	t.Helper()
	out := map[string]datasource.DataSource{}
	for _, f := range New("test")().DataSources(context.Background()) {
		d := f()
		resp := &datasource.MetadataResponse{}
		d.Metadata(context.Background(), datasource.MetadataRequest{ProviderTypeName: "authproxy"}, resp)
		name := strings.TrimPrefix(resp.TypeName, "authproxy_")
		if _, dup := out[name]; dup {
			t.Fatalf("two data sources named %s", resp.TypeName)
		}
		out[name] = d
	}
	return out
}

func dataSourceSchema(t *testing.T, d datasource.DataSource) dschema.Schema {
	t.Helper()
	resp := &datasource.SchemaResponse{}
	d.Schema(context.Background(), datasource.SchemaRequest{}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("schema: %v", resp.Diagnostics)
	}
	if diags := resp.Schema.ValidateImplementation(context.Background()); diags.HasError() {
		t.Fatalf("schema: %v", diags)
	}
	return resp.Schema
}

// dsAttr: one data-source attribute and its path ("token_exchange.client_id").
type dsAttr struct {
	path string
	attr dschema.Attribute
}

func walkDataSource(prefix string, attrs map[string]dschema.Attribute, out *[]dsAttr) {
	for name, a := range attrs {
		p := prefix + name
		*out = append(*out, dsAttr{p, a})
		switch a := a.(type) {
		case dschema.SingleNestedAttribute:
			walkDataSource(p+".", a.Attributes, out)
		case dschema.ListNestedAttribute:
			walkDataSource(p+".", a.NestedObject.Attributes, out)
		case dschema.SetNestedAttribute:
			walkDataSource(p+".", a.NestedObject.Attributes, out)
		}
	}
}

// resourceAttrAt: the resource attribute at a data-source path (nil when the resource has none there).
func resourceAttrAt(attrs map[string]rschema.Attribute, p string) rschema.Attribute {
	name, rest, nested := strings.Cut(p, ".")
	a, ok := attrs[name]
	if !ok {
		return nil
	}
	if !nested {
		return a
	}
	switch a := a.(type) {
	case rschema.SingleNestedAttribute:
		return resourceAttrAt(a.Attributes, rest)
	case rschema.ListNestedAttribute:
		return resourceAttrAt(a.NestedObject.Attributes, rest)
	case rschema.SetNestedAttribute:
		return resourceAttrAt(a.NestedObject.Attributes, rest)
	}
	return nil
}

// secretNameRE: attribute names that would hold a credential (the registry's writeOnly rule, ADR-067 §5) or the
// configuration of a write-only argument. token_exchange (a block of settings) and *_token_* settings that are not
// credentials are listed in notSecret.
var secretNameRE = regexp.MustCompile(`(?i)secret|password|private_?key|token|_wo$|_wo_version$`)

// notSecret: data-source paths whose names match secretNameRE but hold no credential.
var notSecret = map[string]bool{
	"mcp_server.secret_header_name":                       true, // the header's name; the secret is token_wo
	"mcp_server.token_exchange":                           true, // ADR-033 settings block
	"mcp_server.token_exchange.subject_token_type":        true, // an RFC 8693 token type URI
	"mcp_server.token_exchange.requested_token_type":      true,
	"identity_provider.token_exchange":                    true, // settings; its secret is exchange_client_secret_wo
	"identity_provider.token_exchange.retain_user_tokens": true, // a switch
	"identity_provider.token_exchange.token_endpoint":     true, // a URL
	"connection_provider.token_endpoint":                  true, // a URL
	"service_account_tokens.tokens":                       true, // names and dates
	"connection_provider.secret_configured":               true, // whether there is one
}

// A data source never exposes what its resource keeps out of state (ADR-067 §16 #11, condition a): no attribute of any
// data source is sensitive, and none of an entity data source's attributes, at any depth, is write-only or sensitive
// in its resource, or named like a credential unless listed in notSecret.
func TestDataSourcesExposeNoSecret(t *testing.T) {
	resources := map[string]rschema.Schema{}
	for _, k := range entityDataSourceKinds {
		r := k.newResource()
		md := &resource.MetadataResponse{}
		r.Metadata(context.Background(), resource.MetadataRequest{ProviderTypeName: "authproxy"}, md)
		sr := &resource.SchemaResponse{}
		r.Schema(context.Background(), resource.SchemaRequest{}, sr)
		resources[strings.TrimPrefix(md.TypeName, "authproxy_")] = sr.Schema
	}
	seenNames := map[string]bool{}
	for typ, d := range dataSourcesByType(t) {
		var all []dsAttr
		walkDataSource("", dataSourceSchema(t, d).Attributes, &all)
		rs, fromResource := resources[typ]
		for _, a := range all {
			if a.attr.IsSensitive() {
				t.Errorf("%s.%s: sensitive in a data source", typ, a.path)
			}
			last := a.path[strings.LastIndex(a.path, ".")+1:]
			seenNames[typ+"."+a.path] = true
			if secretNameRE.MatchString(last) && !notSecret[typ+"."+a.path] {
				t.Errorf("%s.%s: named like a credential (list it in notSecret if it isn't one)", typ, a.path)
			}
			if !fromResource || a.path == "organization" || a.path == "slug" {
				continue
			}
			ra := resourceAttrAt(rs.Attributes, a.path)
			if ra == nil {
				t.Errorf("%s.%s: not in the resource", typ, a.path)
				continue
			}
			if ra.IsWriteOnly() || ra.IsSensitive() {
				t.Errorf("%s.%s: write-only or sensitive in the resource", typ, a.path)
			}
		}
	}
	for p := range notSecret {
		if !seenNames[p] {
			t.Errorf("notSecret lists %s, which no data source has", p)
		}
	}
}

// The attributes each data source must not have, by name (the walk above checks the flags; this pins the known ones).
func TestDataSourcesDropTheKnownSecretsAndCreateOnlyValues(t *testing.T) {
	ds := dataSourcesByType(t)
	absent := map[string][]string{
		"identity_provider": {"client_secret_wo", "client_secret_wo_version", "token_exchange.exchange_client_secret_wo", "token_exchange.exchange_client_secret_wo_version"},
		"mcp_server":        {"token_wo", "token_wo_version", "spec_document"},
		"site":              {"template_option", "initial_identity_providers"},
	}
	for typ, paths := range absent {
		var all []dsAttr
		walkDataSource("", dataSourceSchema(t, ds[typ]).Attributes, &all)
		have := map[string]bool{}
		for _, a := range all {
			have[a.path] = true
		}
		for _, p := range paths {
			if have[p] {
				t.Errorf("%s: %s must not be in the data source", typ, p)
			}
		}
		if !have["id"] || !have["name"] {
			t.Errorf("%s: id and name expected", typ)
		}
	}
	if _, ok := dataSourceSchema(t, ds["identity_provider"]).Attributes["token_exchange"]; !ok {
		t.Error("identity_provider: token_exchange (without its secret) expected")
	}
}

// Only the lookup keys are configurable; everything else is computed; every top-level attribute is documented.
func TestDataSourcesComputeAllButTheirKeys(t *testing.T) {
	keys := map[string]bool{"slug": true, "organization": true}
	for typ, d := range dataSourcesByType(t) {
		var all []dsAttr
		walkDataSource("", dataSourceSchema(t, d).Attributes, &all)
		for _, a := range all {
			if keys[a.path] || typ+"."+a.path == "service_account_tokens.service_account" {
				continue
			}
			if !a.attr.IsComputed() || a.attr.IsOptional() || a.attr.IsRequired() {
				t.Errorf("%s.%s: must be computed only", typ, a.path)
			}
			if !strings.Contains(a.path, ".") && a.attr.GetMarkdownDescription() == "" {
				t.Errorf("%s.%s: no description", typ, a.path)
			}
		}
	}
}

// Every resource the registry gives a `read` operation has a data source of the same name (ADR-067 §16 #11), and so do
// the organization and the workload identity presets; the provider has no other data source (no list data sources in
// v1).
func TestEveryReadableResourceHasADataSource(t *testing.T) {
	var x struct {
		Resources []struct {
			Type string `json:"type"`
			Read string `json:"read"`
		} `json:"resources"`
	}
	must(t, json.Unmarshal(snapshotRaw(t), &x))
	want := map[string]bool{"organization": true, "workload_identity_presets": true, "service_account_tokens": true}
	for _, r := range x.Resources {
		if r.Read != "" && notYet[r.Type] == "" {
			want[r.Type] = true
		}
	}
	got := dataSourcesByType(t)
	var missing, extra []string
	for typ := range want {
		if got[typ] == nil {
			missing = append(missing, typ)
		}
	}
	for typ := range got {
		if !want[typ] {
			extra = append(extra, typ)
		}
	}
	sort.Strings(missing)
	sort.Strings(extra)
	if len(missing) > 0 || len(extra) > 0 {
		t.Fatalf("missing data sources %v, unexpected %v", missing, extra)
	}
}

// projectValue keeps the target's attributes at every depth (inside objects, lists, sets and maps) and keeps null and
// unknown values as such.
func TestProjectValue(t *testing.T) {
	inner := tftypes.Object{AttributeTypes: map[string]tftypes.Type{"a": tftypes.String, "secret": tftypes.String}}
	innerOut := tftypes.Object{AttributeTypes: map[string]tftypes.Type{"a": tftypes.String}}
	src := tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"keep": tftypes.String, "drop": tftypes.String, "obj": inner,
		"list": tftypes.List{ElementType: inner}, "set": tftypes.Set{ElementType: inner}, "map": tftypes.Map{ElementType: inner},
		"nullobj": inner, "unknown": tftypes.String,
	}}
	dst := tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"keep": tftypes.String, "obj": innerOut,
		"list": tftypes.List{ElementType: innerOut}, "set": tftypes.Set{ElementType: innerOut}, "map": tftypes.Map{ElementType: innerOut},
		"nullobj": innerOut, "unknown": tftypes.String,
	}}
	el := func(a string) tftypes.Value {
		return tftypes.NewValue(inner, map[string]tftypes.Value{"a": tftypes.NewValue(tftypes.String, a), "secret": tftypes.NewValue(tftypes.String, "s3cr3t")})
	}
	v := tftypes.NewValue(src, map[string]tftypes.Value{
		"keep": tftypes.NewValue(tftypes.String, "k"), "drop": tftypes.NewValue(tftypes.String, "s3cr3t"), "obj": el("o"),
		"list":    tftypes.NewValue(tftypes.List{ElementType: inner}, []tftypes.Value{el("l")}),
		"set":     tftypes.NewValue(tftypes.Set{ElementType: inner}, []tftypes.Value{el("s")}),
		"map":     tftypes.NewValue(tftypes.Map{ElementType: inner}, map[string]tftypes.Value{"k": el("m")}),
		"nullobj": tftypes.NewValue(inner, nil), "unknown": tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
	})
	out, err := projectValue(v, dst)
	must(t, err)
	if !out.Type().Equal(dst) {
		t.Fatalf("type %s", out.Type())
	}
	s := out.String()
	if strings.Contains(s, "s3cr3t") || !strings.Contains(s, `"o"`) || !strings.Contains(s, `"l"`) || !strings.Contains(s, `"s"`) || !strings.Contains(s, `"m"`) {
		t.Fatalf("projected: %s", s)
	}
	var m map[string]tftypes.Value
	must(t, out.As(&m))
	if !m["nullobj"].IsNull() || m["unknown"].IsKnown() {
		t.Fatalf("null / unknown: %s", s)
	}
	// A target attribute the source lacks is an error, not a silent null.
	bad := tftypes.Object{AttributeTypes: map[string]tftypes.Type{"missing": tftypes.String}}
	if _, err := projectValue(v, bad); err == nil {
		t.Fatal("want an error for an attribute the resource state lacks")
	}
}

// keptAttribute refuses every write-only or sensitive attribute whatever its name, the configuration of a write-only
// argument, and the per-type create-only names.
func TestKeptAttribute(t *testing.T) {
	cases := []struct {
		name string
		a    rschema.Attribute
		want bool
	}{
		{"credential", rschema.StringAttribute{Optional: true, WriteOnly: true}, false},
		{"header", rschema.StringAttribute{Optional: true, Sensitive: true}, false},
		{"api_key_wo", rschema.StringAttribute{Optional: true}, false},
		{"api_key_wo_version", rschema.Int64Attribute{Optional: true}, false},
		{"template_option", rschema.StringAttribute{Optional: true}, false},
		{"name", rschema.StringAttribute{Required: true}, true},
		{"limits", rschema.SingleNestedAttribute{Optional: true, Attributes: map[string]rschema.Attribute{}}, true},
	}
	for _, c := range cases {
		if got := keptAttribute(c.name, c.a, []string{"template_option"}); got != c.want {
			t.Errorf("%s: kept %v, want %v", c.name, got, c.want)
		}
	}
	// Nested: a write-only attribute inside a block is dropped from the block.
	got, err := dataSourceAttributes(map[string]rschema.Attribute{"block": rschema.SingleNestedAttribute{Optional: true,
		Attributes: map[string]rschema.Attribute{"key": rschema.StringAttribute{Optional: true, WriteOnly: true, Sensitive: true},
			"id": rschema.StringAttribute{Optional: true}}}}, nil)
	must(t, err)
	if b := got["block"].(dschema.SingleNestedAttribute); len(b.Attributes) != 1 || b.Attributes["id"] == nil {
		t.Fatalf("block: %+v", b.Attributes)
	}
}

// A set of objects whose element loses an attribute is refused (two elements could become equal); a resource with
// blocks is refused (not silently shown without them).
func TestDataSourceConversionRefusals(t *testing.T) {
	_, err := dataSourceAttributes(map[string]rschema.Attribute{"items": rschema.SetNestedAttribute{Optional: true,
		NestedObject: rschema.NestedAttributeObject{Attributes: map[string]rschema.Attribute{
			"key": rschema.StringAttribute{Optional: true, WriteOnly: true}, "id": rschema.StringAttribute{Optional: true}}}}}, nil)
	if err == nil || !strings.Contains(err.Error(), "set of objects") {
		t.Fatalf("want the set refusal, got %v", err)
	}
	d := &entityDataSource{kind: entityDataSourceKind{newResource: func() resource.Resource { return blockResource{} }, noun: "thing"}}
	resp := &datasource.SchemaResponse{}
	d.Schema(context.Background(), datasource.SchemaRequest{}, resp)
	if !resp.Diagnostics.HasError() || !strings.Contains(fmt.Sprint(resp.Diagnostics), "blocks") {
		t.Fatalf("want the blocks refusal: %v", resp.Diagnostics)
	}
}

// blockResource: a resource schema with a block.
type blockResource struct{}

func (blockResource) Metadata(_ context.Context, _ resource.MetadataRequest, r *resource.MetadataResponse) {
	r.TypeName = "authproxy_thing"
}
func (blockResource) Schema(_ context.Context, _ resource.SchemaRequest, r *resource.SchemaResponse) {
	r.Schema = rschema.Schema{Attributes: map[string]rschema.Attribute{"id": rschema.StringAttribute{Computed: true}},
		Blocks: map[string]rschema.Block{"b": rschema.SingleNestedBlock{}}}
}
func (blockResource) Create(context.Context, resource.CreateRequest, *resource.CreateResponse) {}
func (blockResource) Read(context.Context, resource.ReadRequest, *resource.ReadResponse)       {}
func (blockResource) Update(context.Context, resource.UpdateRequest, *resource.UpdateResponse) {}
func (blockResource) Delete(context.Context, resource.DeleteRequest, *resource.DeleteResponse) {}
