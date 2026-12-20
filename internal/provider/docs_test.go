package provider

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	dschema "github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	rschema "github.com/hashicorp/terraform-plugin-framework/resource/schema"
)

// The generated documentation (docs/, tfplugindocs) prints each attribute's MarkdownDescription: an attribute without
// one shows as a bare name and type. Every attribute of the provider, every resource and every data source, nested
// ones included, has a description, and none points at AuthProxy's internal design records (ADR-…), which readers of
// the public documentation can't open.
func TestEveryAttributeIsDocumented(t *testing.T) {
	descs := allDescriptions(t)
	if len(descs) < 100 {
		t.Fatalf("only %d descriptions walked", len(descs))
	}
	var bad []string
	for at, d := range descs {
		switch {
		case d == "":
			bad = append(bad, at+": no MarkdownDescription")
		case adrRef.MatchString(d):
			bad = append(bad, at+": names an internal ADR: "+adrRef.FindString(d))
		}
	}
	sort.Strings(bad)
	for _, b := range bad {
		t.Error(b)
	}
}

var adrRef = regexp.MustCompile(`ADR-\d+`)

// allDescriptions: the MarkdownDescription of the provider, each resource and data source, and every attribute in
// them (nested ones too) and in each resource identity, by path ("authproxy_site.path_rules.action",
// "authproxy_site.identity.slug", "data.authproxy_site.slug").
func allDescriptions(t *testing.T) map[string]string {
	t.Helper()
	ctx := context.Background()
	p := New("test")().(*authproxyProvider)
	out := map[string]string{}

	presp := &provider.SchemaResponse{}
	p.Schema(ctx, provider.SchemaRequest{}, presp)
	out["provider"] = presp.Schema.MarkdownDescription
	for name, a := range presp.Schema.Attributes {
		out["provider."+name] = a.GetMarkdownDescription()
	}

	for _, f := range p.Resources(ctx) {
		r := f()
		mresp := &resource.MetadataResponse{}
		r.Metadata(ctx, resource.MetadataRequest{ProviderTypeName: "authproxy"}, mresp)
		sresp := &resource.SchemaResponse{}
		r.Schema(ctx, resource.SchemaRequest{}, sresp)
		out[mresp.TypeName] = sresp.Schema.MarkdownDescription
		resourceDescriptions(out, mresp.TypeName, sresp.Schema.Attributes)
		if withID, ok := r.(resource.ResourceWithIdentity); ok {
			iresp := &resource.IdentitySchemaResponse{}
			withID.IdentitySchema(ctx, resource.IdentitySchemaRequest{}, iresp)
			for name, a := range iresp.IdentitySchema.Attributes {
				out[mresp.TypeName+".identity."+name] = a.GetMarkdownDescription()
			}
		}
	}

	for _, f := range p.DataSources(ctx) {
		d := f()
		mresp := &datasource.MetadataResponse{}
		d.Metadata(ctx, datasource.MetadataRequest{ProviderTypeName: "authproxy"}, mresp)
		sresp := &datasource.SchemaResponse{}
		d.Schema(ctx, datasource.SchemaRequest{}, sresp)
		if sresp.Diagnostics.HasError() {
			t.Fatalf("%s: %v", mresp.TypeName, sresp.Diagnostics)
		}
		out["data."+mresp.TypeName] = sresp.Schema.MarkdownDescription
		dataSourceDescriptions(out, "data."+mresp.TypeName, sresp.Schema.Attributes)
	}
	return out
}

func resourceDescriptions(out map[string]string, prefix string, attrs map[string]rschema.Attribute) {
	for name, a := range attrs {
		at := prefix + "." + name
		out[at] = a.GetMarkdownDescription()
		switch n := a.(type) {
		case rschema.SingleNestedAttribute:
			resourceDescriptions(out, at, n.Attributes)
		case rschema.ListNestedAttribute:
			resourceDescriptions(out, at, n.NestedObject.Attributes)
		case rschema.SetNestedAttribute:
			resourceDescriptions(out, at, n.NestedObject.Attributes)
		case rschema.MapNestedAttribute:
			resourceDescriptions(out, at, n.NestedObject.Attributes)
		}
	}
}

func dataSourceDescriptions(out map[string]string, prefix string, attrs map[string]dschema.Attribute) {
	for name, a := range attrs {
		at := prefix + "." + name
		out[at] = a.GetMarkdownDescription()
		switch n := a.(type) {
		case dschema.SingleNestedAttribute:
			dataSourceDescriptions(out, at, n.Attributes)
		case dschema.ListNestedAttribute:
			dataSourceDescriptions(out, at, n.NestedObject.Attributes)
		case dschema.SetNestedAttribute:
			dataSourceDescriptions(out, at, n.NestedObject.Attributes)
		case dschema.MapNestedAttribute:
			dataSourceDescriptions(out, at, n.NestedObject.Attributes)
		}
	}
}

// The public pages (docs/, generated from templates/ and examples/) and the README don't point at AuthProxy's internal
// design records or its private repository either.
func TestPublicDocsNameNothingInternal(t *testing.T) {
	internal := regexp.MustCompile(`ADR-\d+|(?i)\bmonorepo\b`)
	root := filepath.Join("..", "..")
	files := []string{filepath.Join(root, "README.md")}
	for _, dir := range []string{"docs", "templates", "examples"} {
		must(t, filepath.WalkDir(filepath.Join(root, dir), func(p string, d fs.DirEntry, err error) error {
			if err == nil && !d.IsDir() {
				files = append(files, p)
			}
			return err
		}))
	}
	if len(files) < 50 {
		t.Fatalf("only %d files walked", len(files))
	}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		must(t, err)
		for i, line := range strings.Split(string(raw), "\n") {
			if m := internal.FindString(line); m != "" {
				t.Errorf("%s:%d names %q", f, i+1, m)
			}
		}
	}
}
