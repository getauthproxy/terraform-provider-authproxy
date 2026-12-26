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

// More ways to the same detach, found by an independent review; and what must still work.
func TestEndToEndIdentityProviderDetachInOtherShapes(t *testing.T) {
	idp := func(name, provider, extra string) string {
		return "resource \"authproxy_site_identity_provider\" \"" + name + "\" {\n  site              = authproxy_site.s.slug\n  identity_provider = \"" + provider + "\"\n" + extra + "}\n"
	}
	site := strings.SplitN(attachIdPConfig("a", ""), "resource \"authproxy_site_identity_provider\"", 2)[0]
	const after = "  depends_on = [authproxy_site_identity_provider.a]\n"
	list := func(items string) string {
		return site + "resource \"authproxy_site_identity_provider\" \"n\" {\n  count             = length([" + items + "])\n  site              = authproxy_site.s.slug\n  identity_provider = [" + items + "][count.index]\n}\n"
	}
	h := newHarness(t)
	for name, c := range map[string]struct {
		first, then string
		args        []string
		refused     bool
	}{
		"a chain of replacements": {site + idp("a", "google", "") + idp("c", "github", after), site + idp("a", "github", "") + idp("c", "microsoft", after), nil, true},
		"one after the other":     {site + idp("a", "google", "") + idp("c", "github", ""), site + idp("a", "github", "") + idp("c", "microsoft", ""), []string{"-parallelism=1"}, true},
		"an import, not moved": {site + idp("a", "google", ""), site + idp("b", "google", "") + "import {\n  to = authproxy_site_identity_provider.b\n  id = \"" + h.org + "/tf-signin/google\"\n}\n",
			nil, true},
		"a shifted count":     {list(`"google", "github"`), list(`"github"`), nil, true},
		"the last of a count": {list(`"google", "github"`), list(`"google"`), nil, false},
		"another provider":    {site + idp("a", "google", ""), site + idp("a", "microsoft", ""), nil, false},
		"another site's":      {site + idp("a", "google", ""), site + idp("a", "google", "") + strings.NewReplacer(`"s"`, `"s2"`, "tf-signin", "tf-signin-2").Replace(site) + strings.ReplaceAll(idp("d", "google", ""), "site.s.", "site.s2."), nil, false},
	} {
		dir := t.TempDir()
		h.apply(dir, c.first)
		before := h.detaches()
		writeConfig(t, dir, c.then)
		code, out := h.tf(dir, append([]string{"apply", "-auto-approve", "-input=false"}, c.args...)...)
		if c.refused && (code == 0 || !strings.Contains(oneLine(out), "detach and attach the same identity provider") || h.detaches() != before) {
			t.Errorf("%s: want a refusal (%d, %d detached):\n%s", name, code, h.detaches()-before, out)
		}
		if !c.refused {
			if code != 0 {
				t.Errorf("%s (%d):\n%s", name, code, out)
			}
			h.planIsEmpty(dir)
		}
		if code, out := h.tf(dir, "destroy", "-auto-approve", "-input=false", "-refresh=false"); code != 0 {
			t.Fatalf("%s: destroy (%d):\n%s", name, code, out)
		}
	}
}

// The way out of a shifted count that the message names: for_each, with a moved block from each index to its key.
func TestEndToEndCountOfIdentityProvidersBecomesForEach(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	site := strings.SplitN(attachIdPConfig("a", ""), "resource \"authproxy_site_identity_provider\"", 2)[0]
	h.apply(dir, site+`resource "authproxy_site_identity_provider" "n" {
  count             = 2
  site              = authproxy_site.s.slug
  identity_provider = ["google", "github"][count.index]
}
`)
	each := `resource "authproxy_site_identity_provider" "n" {
  for_each          = toset(["github"])
  site              = authproxy_site.s.slug
  identity_provider = each.key
}
moved {
  from = authproxy_site_identity_provider.n[0]
  to   = authproxy_site_identity_provider.n["google"]
}
moved {
  from = authproxy_site_identity_provider.n[1]
  to   = authproxy_site_identity_provider.n["github"]
}
`
	h.apply(dir, site+each)
	h.planIsEmpty(dir)
	if h.detaches() != 1 { // google, taken out
		t.Fatalf("%d detached", h.detaches())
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
	if code, out := h.tf(dir, "plan", "-input=false"); code != 0 || !strings.Contains(oneLine(out), "end for good the tokens it got there") {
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
