package provider

import (
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

func send(t *testing.T, h http.Handler, method, path, body string) int {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+e2eToken)
	req.Header.Set("User-Agent", "terraform-provider-authproxy/test terraform/1.14.3 (linux-amd64; ci)")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w.Code
}

// The contract cleanup deletes only what the server created for the provider: a refused create (slug taken, sign-in
// refused) names an entity that may not be the test's.
func TestCleanupIgnoresRefusedCreates(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if strings.Contains(string(raw), `"taken"`) {
			w.WriteHeader(409)
			_, _ = io.WriteString(w, `{"code":"slug_taken"}`)
			return
		}
		_, _ = io.WriteString(w, `{"success":true}`)
	})
	h := &harness{t: t, org: "acme", rec: &recorder{inner: inner, org: "acme"}}
	send(t, h.rec, "POST", "/api/acme/service-accounts", `{"slug":"taken"}`)
	send(t, h.rec, "POST", "/api/acme/service-accounts", `{"slug":"mine"}`)
	req := httptest.NewRequest("POST", "/api/acme/identity-providers", strings.NewReader(`{"slug":"nobearer"}`))
	h.rec.ServeHTTP(httptest.NewRecorder(), req) // the shim's 401
	if got := strings.Join(h.createdByProvider(), ","); got != "service-accounts/mine" {
		t.Fatalf("to clean up: %q", got)
	}
}

func TestContractURLMustBeLocal(t *testing.T) {
	for _, ok := range []string{"http://localhost:8788", "http://127.0.0.1:9000", "http://[::1]:8788"} {
		if _, err := contractURL(ok); err != nil {
			t.Errorf("%s refused: %v", ok, err)
		}
	}
	for _, bad := range []string{"https://dash.authproxy.app", "http://10.0.0.5:8788", "file:///tmp/x", "http://localhost.evil.example"} {
		if _, err := contractURL(bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

func TestSiteSlugIsValid(t *testing.T) {
	re := regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)
	for _, name := range []string{"TestEndToEndIdentityProvider_InUse/sub_case", "Test__x", strings.Repeat("TestLong", 20)} {
		s := siteSlug(name)
		if !re.MatchString(s) || len(s) > 50 || strings.Contains(s, "--") {
			t.Errorf("%q → %q", name, s)
		}
	}
}

// Contract mode refuses an organization that already holds entities the provider manages (built-ins aside).
func TestLeftoversFindsExistingEntities(t *testing.T) {
	api := newFakeAPI("acme")
	h := &harness{t: t, org: "acme", api: api, rec: &recorder{inner: api, org: "acme"}}
	if left := h.leftovers(); len(left) != 0 {
		t.Fatalf("empty organization: %v", left)
	}
	api.accounts["ci"] = map[string]any{"slug": "ci"}
	if left := h.leftovers(); strings.Join(left, ",") != "service-accounts/ci" {
		t.Fatalf("leftovers: %v", left)
	}
}

// The harness refuses a call whose User-Agent isn't the provider's full one (useragent.go), so every e2e test checks it.
func TestHarnessChecksTheUserAgent(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, `{}`) })
	rec := &recorder{inner: inner, org: "acme"}
	for ua, want := range map[string]int{
		"terraform-provider-authproxy/0.2.0 terraform/1.14.3 (linux-amd64; ci)":         200,
		"terraform-provider-authproxy/0.2.0 terraform/1.14.3 (darwin-arm64; ci; agent)": 200,
		"terraform-provider-authproxy/0.2.0 terraform/1.14.3":                           400,
		"terraform-provider-authproxy/0.2.0 (linux-amd64; ci)":                          400,
		"Go-http-client/1.1": 400,
	} {
		req := httptest.NewRequest("GET", "/api/orgs", nil)
		req.Header.Set("Authorization", "Bearer "+e2eToken)
		req.Header.Set("User-Agent", ua)
		w := httptest.NewRecorder()
		rec.ServeHTTP(w, req)
		if w.Code != want {
			t.Errorf("%q: %d, want %d", ua, w.Code, want)
		}
	}
}
