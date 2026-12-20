package provider

import (
	"slices"
	"strings"
	"testing"
)

// required-operations.json is a sorted list of unique operation ids (the monorepo's contract run checks it equals the
// operations the end-to-end tests call).
func TestRequiredOperationsList(t *testing.T) {
	ops := requiredOperations()
	if len(ops) < 20 || !slices.IsSorted(ops) || len(slices.Compact(slices.Clone(ops))) != len(ops) {
		t.Fatalf("required-operations.json: %v", ops)
	}
	for _, want := range []string{"manifest_get", "sites_get", "service_accounts_create"} {
		if !slices.Contains(ops, want) {
			t.Errorf("%s missing", want)
		}
	}
}

// An AuthProxy without an operation this provider calls fails the plan at configure time, naming the operations, before
// anything is read or written.
func TestEndToEndConfigureRefusesMissingOperations(t *testing.T) {
	h := newHarness(t)
	h.skipInContract("the real registry has every operation")
	h.api.mu.Lock()
	h.api.missingOps = map[string]bool{"sites_update_path_rules": true, "access_policies_get": true}
	h.api.mu.Unlock()
	dir := t.TempDir()
	writeConfig(t, dir, rlpConfig("\n  requests_per_minute = 60"))
	code, out := h.tf(dir, "plan", "-input=false")
	if code == 0 || !strings.Contains(flat(out), "doesn't have the operations access_policies_get, sites_update_path_rules") {
		t.Fatalf("want the missing operations (%d):\n%s", code, out)
	}
	if n := h.count("POST") + h.count("PATCH") + h.count("DELETE"); n != 0 {
		t.Fatalf("%d writes sent", n)
	}
	for _, r := range h.rec.requests {
		if strings.Contains(r, "rate-limit-policies") {
			t.Fatalf("a read was sent: %s", r)
		}
	}
	// With every operation, the same configuration plans.
	h.api.mu.Lock()
	h.api.missingOps = nil
	h.api.mu.Unlock()
	if code, out := h.tf(dir, "plan", "-input=false"); code != 0 {
		t.Fatalf("plan (%d):\n%s", code, out)
	}
}
