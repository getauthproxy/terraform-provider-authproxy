package provider

import (
	"net/http"
	"strings"
	"testing"
)

func attachIdPConfig(name, extra string) string {
	return `resource "authproxy_site" "s" {
  name        = "Sign-in"
  slug        = "tf-signin"
  backend_url = "https://app.example.com"
}
resource "authproxy_site_identity_provider" "` + name + `" {
  site              = authproxy_site.s.slug
  identity_provider = "google"
}
` + extra
}

// detaches: how many detach calls the provider sent.
func (h *harness) detaches() int {
	h.rec.mu.Lock()
	defer h.rec.mu.Unlock()
	n := 0
	for _, r := range h.rec.requests {
		if strings.Contains(r, "/detach") {
			n++
		}
	}
	return n
}

// An identity provider is never detached only to be attached again: people's sessions would end for nothing.
func TestEndToEndIdentityProviderIsNeverDetachedToBeAttachedAgain(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	h.apply(dir, attachIdPConfig("a", ""))
	refused := func(what string, args ...string) {
		t.Helper()
		code, out := h.tf(dir, append([]string{"apply", "-auto-approve", "-input=false"}, args...)...)
		if code == 0 || !strings.Contains(oneLine(out), "detach and attach the same identity provider") || h.detaches() != 0 {
			t.Fatalf("%s: want a refusal (%d, %d detached):\n%s", what, code, h.detaches(), out)
		}
	}
	refused("-replace", "-replace=authproxy_site_identity_provider.a")
	refused("-replace without a refresh", "-refresh=false", "-replace=authproxy_site_identity_provider.a")
	if code, out := h.tf(dir, "taint", "authproxy_site_identity_provider.a"); code != 0 {
		t.Fatal(out)
	}
	refused("a taint")
	if code, out := h.tf(dir, "untaint", "authproxy_site_identity_provider.a"); code != 0 {
		t.Fatal(out)
	}
	writeConfig(t, dir, attachIdPConfig("b", ""))
	for i := 0; i < 5; i++ { // Terraform plans both in any order
		refused("renamed")
	}
	moved := attachIdPConfig("b", "moved {\n  from = authproxy_site_identity_provider.a\n  to   = authproxy_site_identity_provider.b\n}\n")
	from := h.count(http.MethodPost)
	h.apply(dir, moved)
	if h.count(http.MethodPost) != from {
		t.Fatal("a moved block wrote something")
	}
	// An import, a change elsewhere, a provider added and one taken away: no other one is detached.
	h.importedAgain(dir, "authproxy_site_identity_provider.b", h.org+"/tf-signin/google")
	github := "resource \"authproxy_site_identity_provider\" \"c\" {\n  site = authproxy_site.s.slug\n  identity_provider = \"github\"\n}\n"
	h.apply(dir, strings.Replace(moved, `"https://app.example.com"`, "\"https://app.example.com\"\n  session_duration = 3600", 1)+github)
	if n := h.detaches(); n != 0 {
		t.Fatalf("%d detached", n)
	}
	h.apply(dir, moved)
	if n := h.detaches(); n != 1 {
		t.Fatalf("one taken away: %d detached", n)
	}
	if left := h.heldSite("tf-signin")["identityProviders"].([]any); len(left) != 1 || left[0].(map[string]any)["slug"] != "google" {
		t.Fatalf("left: %v", left)
	}
}

// A service account's attachment renamed without a moved block: its tokens there end, and the plan says so.
func TestEndToEndRenamedAttachmentSaysWhatEnds(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	cfg := func(name string) string {
		return `resource "authproxy_service_account" "x" {
  name = "Job"
  slug = "tf-job"
}
resource "authproxy_site" "s" {
  name        = "Api"
  slug        = "tf-job-api"
  site_type   = "api"
  backend_url = "https://app.example.com"
}
resource "authproxy_site_service_account" "` + name + `" {
  site            = authproxy_site.s.slug
  service_account = authproxy_service_account.x.slug
}`
	}
	h.apply(dir, cfg("x"))
	writeConfig(t, dir, cfg("renamed"))
	if code, out := h.tf(dir, "plan", "-input=false"); code != 0 || !strings.Contains(oneLine(out), "ends the tokens it got there") {
		t.Fatalf("(%d):\n%s", code, out)
	}
}

// Another client id is another set of people: the plan says that they may have to sign in again.
func TestEndToEndIdentityProviderTrustChangeWarns(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	cfg := idpConfig("", "s3cret-one", 1)
	h.apply(dir, cfg)
	const warning = "People may have to sign in again"
	writeConfig(t, dir, strings.Replace(cfg, "client_id", "sub_claim = \"oid\"\n  client_id", 1))
	if code, out := h.tf(dir, "plan", "-input=false"); code != 0 || !strings.Contains(out, warning) {
		t.Fatalf("(%d):\n%s", code, out)
	}
	writeConfig(t, dir, strings.Replace(cfg, "client_id", "description = \"d\"\n  client_id", 1))
	if code, out := h.tf(dir, "plan", "-input=false"); code != 0 || strings.Contains(out, warning) {
		t.Fatalf("(%d):\n%s", code, out)
	}
}
