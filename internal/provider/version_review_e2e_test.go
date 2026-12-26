package provider

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// between runs fn on every call the provider makes, in place of the API's handler (next).
type between struct {
	next http.Handler
	fn   func(w http.ResponseWriter, r *http.Request, next http.Handler)
}

func (b *between) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get(fromProviderHeader) == "" {
		b.next.ServeHTTP(w, r)
		return
	}
	b.fn(w, r, b.next)
}

// changeAfter: somebody's change arrives right after the provider's first call whose path ends in suffix.
func (h *harness) changeAfter(suffix, path string, body map[string]any) {
	h.skipInContract("a change between two calls of one apply")
	done := false
	h.rec.inner = &between{h.rec.inner, func(w http.ResponseWriter, r *http.Request, next http.Handler) {
		next.ServeHTTP(w, r)
		if !done && strings.HasSuffix(r.URL.Path, suffix) {
			done = true
			raw, _ := json.Marshal(body)
			rec := httptest.NewRecorder()
			next.ServeHTTP(rec, httptest.NewRequest(http.MethodPatch, h.path(path), strings.NewReader(string(raw))))
			if rec.Code != 200 {
				h.t.Errorf("the change by hand failed: %d %s", rec.Code, rec.Body)
			}
		}
	}}
}

func oneLine(out string) string {
	return strings.Join(strings.Fields(strings.ReplaceAll(out, "│", " ")), " ")
}

func versionedSite(siteType, backend, rules string) string {
	return `resource "authproxy_site" "x" {
  name             = "App"
  slug             = "tf-between"
  site_type        = "` + siteType + `"
  backend_url      = "` + backend + `"
  session_duration = 3600
  path_rules       = [` + rules + `]
}`
}

const healthRule = `{ path = "/health", action = "public" }`

// A change made while a type change is applied (after its first write) isn't undone by the writes that follow.
func TestEndToEndTypeChangeDoesNotAdoptAnUnseenChange(t *testing.T) {
	for name, c := range map[string]struct {
		segment string
		body    map[string]any
		held    func(site map[string]any) bool
	}{
		"session":    {"/session", map[string]any{"sessionDuration": 600}, func(s map[string]any) bool { return s["sessionDuration"] == 600.0 }},
		"path rules": {"/path-rules", map[string]any{"rules": []any{}}, func(s map[string]any) bool { return len(s["pathRules"].([]any)) == 0 }},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			dir := t.TempDir()
			h.apply(dir, versionedSite("web", "https://app.example.com", healthRule))
			h.changeAfter("/type", "sites/tf-between"+c.segment, c.body)
			next := strings.Replace(healthRule, "/health", "/ping", 1) // rules change too, so they are written after the type
			writeConfig(t, dir, versionedSite("api", "https://app.example.com", next))
			code, out := h.tf(dir, "apply", "-auto-approve", "-input=false")
			if code == 0 || !strings.Contains(oneLine(out), "Some settings of this resource were already written, and the state has them.") {
				t.Fatalf("want a refusal that says what was written, got (%d):\n%s", code, out)
			}
			site := h.mustCall(http.MethodGet, h.path("sites/tf-between"), nil)["site"].(map[string]any)
			if site["siteType"] != "api" || !c.held(site) {
				t.Fatalf("the change by hand was undone: %v", site)
			}
		})
	}
}

// Every type change in turn, with rules, sessions, MCP Apps and ID-JAG: nobody else changed anything, so nothing stops.
func TestEndToEndTypeChangesAreNoFalseConflict(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	mcp := strings.Replace(versionedSite("mcp", "https://app.example.com/mcp", ""), "path_rules", "mcp_apps = true\n  id_jag = true\n  path_rules", 1)
	for _, cfg := range []string{
		versionedSite("web", "https://app.example.com", healthRule), mcp,
		versionedSite("web", "https://app.example.com", healthRule),
		versionedSite("api", "https://app.example.com/v1", healthRule), mcp,
		strings.Replace(versionedSite("web", "x", ""), `backend_url      = "x"`, "tunnel = {}", 1),
		versionedSite("api", "https://app.example.com/v2", healthRule),
	} {
		h.apply(dir, cfg)
		if code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false"); code != 0 {
			t.Fatalf("plan after apply isn't empty (%d):\n%s", code, out)
		}
	}
	// The tunnel turned on by hand, exactly as planned, is no conflict.
	code, out := h.plannedThenChanged(dir, strings.Replace(versionedSite("api", "x", ""), `backend_url      = "x"`, "tunnel = {}", 1), func() {
		h.mustCall(http.MethodPatch, h.path("sites/tf-between/tunnel"), map[string]any{"enable": true})
	})
	if code != 0 {
		t.Fatalf("the same change by hand is no conflict (%d):\n%s", code, out)
	}
}

const limitedAccount = `resource "authproxy_rate_limit_policy" "a" {
  name                = "A"
  slug                = "limit-a"
  requests_per_minute = 10
}
resource "authproxy_rate_limit_policy" "b" {
  name                = "B"
  slug                = "limit-b"
  requests_per_minute = 1
}
resource "authproxy_service_account" "x" {
  name              = "NAME"
  slug              = "ci"
  rate_limit_policy = authproxy_rate_limit_policy.a.slug
}`

// The account's rate-limit policy can change without moving its version: it is compared too.
func TestEndToEndServiceAccountLimitChangedWithoutAVersion(t *testing.T) {
	h := newHarness(t)
	h.skipInContract("a change that leaves updatedAt alone")
	dir := t.TempDir()
	h.apply(dir, strings.Replace(limitedAccount, "NAME", "CI", 1))
	code, out := h.plannedThenChanged(dir, strings.Replace(limitedAccount, "NAME", "CI two", 1), func() {
		h.api.mu.Lock()
		h.api.accounts["ci"]["rateLimitPolicy"] = map[string]any{"slug": "limit-b", "name": "B"}
		h.api.mu.Unlock()
	})
	refusedAsChanged(t, code, out)
	if !strings.Contains(out, "rate_limit_policy") {
		t.Fatalf("the refusal doesn't name rate_limit_policy:\n%s", out)
	}
}

// A first attempt answered 503 but applied: the second is refused, and the message doesn't blame somebody else for sure.
func TestEndToEndRetriedWriteThatWasApplied(t *testing.T) {
	h := newHarness(t)
	h.skipInContract("a 503 after a write")
	dir := t.TempDir()
	h.apply(dir, strings.Replace(limitedAccount, "NAME", "CI", 1))
	first := true
	h.rec.inner = &between{h.rec.inner, func(w http.ResponseWriter, r *http.Request, next http.Handler) {
		if r.Method == http.MethodPatch && first {
			first = false
			next.ServeHTTP(httptest.NewRecorder(), r)
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		next.ServeHTTP(w, r)
	}}
	cfg := strings.Replace(limitedAccount, "NAME", "CI two", 1)
	writeConfig(t, dir, cfg)
	code, out := h.tf(dir, "apply", "-auto-approve", "-input=false")
	if flat := oneLine(out); code == 0 || !strings.Contains(flat, "Either the first attempt was applied after all") || strings.Contains(flat, "Nothing was written") {
		t.Fatalf("(%d):\n%s", code, out)
	}
	if code, out := h.tf(dir, "plan", "-detailed-exitcode", "-input=false"); code != 0 {
		t.Fatalf("the next plan has nothing left to do (%d):\n%s", code, out)
	}
}

// A state from provider 0.2.0 has no version. The refresh of any plan adds it; with -refresh=false an update stops.
func TestEndToEndStateWithoutAVersion(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	h.apply(dir, strings.Replace(limitedAccount, "NAME", "CI", 1))
	file := filepath.Join(dir, "terraform.tfstate")
	forget := func() {
		raw, err := os.ReadFile(file)
		must(t, err)
		var st map[string]any
		must(t, json.Unmarshal(raw, &st))
		for _, r := range st["resources"].([]any) {
			for _, i := range r.(map[string]any)["instances"].([]any) {
				delete(i.(map[string]any), "private")
			}
		}
		raw, _ = json.Marshal(st)
		must(t, os.WriteFile(file, raw, 0o600))
	}
	for _, change := range [][2]string{{"NAME", "CI two"}, {`"A"`, `"A two"`}} {
		forget()
		cfg := strings.Replace(strings.Replace(limitedAccount, change[0], change[1], 1), "NAME", "CI", 1)
		writeConfig(t, dir, cfg)
		code, out := h.tf(dir, "apply", "-auto-approve", "-refresh=false", "-input=false")
		if code == 0 || !strings.Contains(oneLine(out), "run it again without -refresh=false") {
			t.Fatalf("%v (%d):\n%s", change, code, out)
		}
		h.apply(dir, cfg)
		h.apply(dir, strings.Replace(limitedAccount, "NAME", "CI", 1))
	}
}

// A backend moved, then the rules refused: the message says that something was written.
func TestEndToEndPartialUpdateSaysSo(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	h.apply(dir, versionedSite("web", "https://app.example.com", ""))
	h.changeAfter("/backend", "sites/tf-between/path-rules", map[string]any{"rules": []any{map[string]any{"path": "/x", "action": "public"}}})
	writeConfig(t, dir, versionedSite("web", "https://new.example.com", healthRule))
	code, out := h.tf(dir, "apply", "-auto-approve", "-input=false")
	if flat := oneLine(out); code == 0 || !strings.Contains(flat, "were already written") || strings.Contains(flat, "Nothing was written") {
		t.Fatalf("(%d):\n%s", code, out)
	}
	// The state has the new backend: the next plan shows only the rules.
	_, out = h.tf(dir, "plan", "-refresh=false", "-input=false")
	if strings.Contains(out, "new.example.com") || !strings.Contains(out, "/health") {
		t.Fatalf("the plan after a partial update:\n%s", out)
	}
}
