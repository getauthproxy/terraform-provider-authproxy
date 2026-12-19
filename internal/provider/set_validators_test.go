package provider

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

func listProblems(e eachString, elems ...attr.Value) []string {
	resp := &validator.ListResponse{}
	e.ValidateList(context.Background(), validator.ListRequest{Path: path.Root("x"), ConfigValue: types.ListValueMust(types.StringType, elems)}, resp)
	setResp := &validator.SetResponse{}
	e.ValidateSet(context.Background(), validator.SetRequest{Path: path.Root("x"), ConfigValue: types.SetValueMust(types.StringType, elems)}, setResp)
	var out []string
	for _, d := range append(resp.Diagnostics, setResp.Diagnostics...) {
		out = append(out, d.Detail())
	}
	return out
}

// An element whose value is only known at apply (`groups_claim = [res.attr]`) still counts towards min and max.
func TestEachStringCountsUnknownElements(t *testing.T) {
	e := eachString{rule: matches(noControlRE, "no control characters"), min: 1, max: 2}
	if p := listProblems(e, types.StringUnknown()); len(p) != 0 {
		t.Fatalf("one unknown element meets min 1: %v", p)
	}
	if p := listProblems(e, types.StringValue("a"), types.StringUnknown(), types.StringValue("b")); len(p) != 2 {
		t.Fatalf("three elements (one unknown) exceed max 2, in the list and the set: %v", p)
	}
	if p := listProblems(e); len(p) != 2 {
		t.Fatalf("no element is under min 1: %v", p)
	}
	if p := listProblems(e, types.StringValue("a\x01")); len(p) != 2 {
		t.Fatalf("a known element is still checked: %v", p)
	}
}

func TestEachStringRefusesANullElement(t *testing.T) {
	var msgs []string
	eachString{rule: oneOf("a")}.check([]types.String{types.StringValue("a"), types.StringNull()}, func(m string) { msgs = append(msgs, m) })
	if len(msgs) != 1 || msgs[0] != "has a null element" {
		t.Fatalf("got %v", msgs)
	}
}
