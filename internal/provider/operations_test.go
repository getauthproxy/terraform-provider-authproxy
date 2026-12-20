package provider

import (
	"net/http/httptest"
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

// The fake refuses a provider call to a route it doesn't know, or to an operation missing from
// required-operations.json, so the provider's CI catches a call the configure-time check wouldn't cover.
func TestFakeRefusesUnlistedOperations(t *testing.T) {
	f := newFakeAPI("acme")
	call := func(method, path string) (int, string) {
		r := httptest.NewRequest(method, path, nil)
		r.Header.Set(fromProviderHeader, "1")
		w := httptest.NewRecorder()
		f.ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	if code, body := call("GET", "/api/acme/no-such-thing"); code != 500 || !strings.Contains(body, "fake_unknown_route") {
		t.Fatalf("unknown route: %d %s", code, body)
	}
	fakeRoutes = append(fakeRoutes, struct{ method, path, op string }{"GET", "/api/{org}/unlisted-things", "unlisted_things_list"})
	t.Cleanup(func() { fakeRoutes = fakeRoutes[:len(fakeRoutes)-1] })
	if code, body := call("GET", "/api/acme/unlisted-things"); code != 500 || !strings.Contains(body, "fake_unlisted_operation") {
		t.Fatalf("unlisted operation: %d %s", code, body)
	}
	if code, body := call("GET", "/api/acme/service-accounts/x"); code == 500 {
		t.Fatalf("a listed operation was refused: %s", body)
	}
	if got := fakeOperation("POST", "/api/acme/sites/s/identity-providers/attach"); got != "sites_attach_identity_provider" {
		t.Fatalf("most literal template: %q", got)
	}
}
