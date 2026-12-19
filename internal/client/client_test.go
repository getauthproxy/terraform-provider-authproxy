package client

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/getauthproxy/terraform-provider-authproxy/internal/auth"
)

type fakeTokens struct {
	tokens      []string
	scope       string
	base        string
	gets, drops int
}

func (f *fakeTokens) Token(context.Context) (*auth.Token, error) {
	t := f.tokens[0]
	if f.drops > 0 && len(f.tokens) > 1 {
		t = f.tokens[1]
	}
	f.gets++
	return &auth.Token{AccessToken: t, Scope: f.scope, APIBase: f.base}, nil
}

func (f *fakeTokens) Invalidate() { f.drops++ }

func TestDoSendsTheBearerAndJSONAndDecodes(t *testing.T) {
	var got *http.Request
	var body map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r
		_ = json.NewDecoder(r.Body).Decode(&body)
		_, _ = io.WriteString(w, `{"serviceAccount":{"slug":"ci"}}`)
	}))
	defer srv.Close()
	ft := &fakeTokens{tokens: []string{"ap_at_1"}, scope: "dashboard:read dashboard:write", base: srv.URL}
	c := New(ft, "terraform-provider-authproxy/test")
	var out struct {
		ServiceAccount struct{ Slug string } `json:"serviceAccount"`
	}
	err := c.Do(context.Background(), http.MethodPatch, Path("api", "acme", "service-accounts", "ci"), url.Values{"x": {"1"}}, map[string]any{"name": "CI"}, &out)
	if err != nil {
		t.Fatal(err)
	}
	if got.Header.Get("Authorization") != "Bearer ap_at_1" || got.Header.Get("User-Agent") != "terraform-provider-authproxy/test" {
		t.Fatalf("headers %v", got.Header)
	}
	if got.URL.Path != "/api/acme/service-accounts/ci" || got.URL.RawQuery != "x=1" || body["name"] != "CI" || out.ServiceAccount.Slug != "ci" {
		t.Fatalf("got %s ?%s %v %+v", got.URL.Path, got.URL.RawQuery, body, out)
	}
}

func TestA401AsksForANewTokenOnce(t *testing.T) {
	var auths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auths = append(auths, r.Header.Get("Authorization"))
		if r.Header.Get("Authorization") != "Bearer fresh" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = io.WriteString(w, `{}`)
	}))
	defer srv.Close()
	ft := &fakeTokens{tokens: []string{"stale", "fresh"}, base: srv.URL}
	if err := New(ft, "").Do(context.Background(), http.MethodGet, "/api/orgs", nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if ft.drops != 1 || len(auths) != 2 || auths[1] != "Bearer fresh" {
		t.Fatalf("drops=%d auths=%v", ft.drops, auths)
	}

	// A second 401 is an error, not a loop.
	ft2 := &fakeTokens{tokens: []string{"stale"}, base: srv.URL}
	err := New(ft2, "").Do(context.Background(), http.MethodGet, "/api/orgs", nil, nil, nil)
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Status != 401 || ft2.drops != 1 {
		t.Fatalf("err=%v drops=%d", err, ft2.drops)
	}
}

func TestAReadOnlySignInSendsNoWrite(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++ }))
	defer srv.Close()
	ft := &fakeTokens{tokens: []string{"t"}, scope: "dashboard:read offline_access", base: srv.URL}
	c := New(ft, "")
	for _, m := range []string{http.MethodPost, http.MethodPatch, http.MethodDelete} {
		if err := c.Do(context.Background(), m, "/api/acme/x", nil, nil, nil); !errors.Is(err, ErrReadOnly) {
			t.Fatalf("%s: %v", m, err)
		}
	}
	if err := c.Do(context.Background(), http.MethodGet, "/api/acme/x", nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if hits != 1 {
		t.Fatalf("only the read reaches the server: %d", hits)
	}
}

func TestErrorsCarryTheAPIsCodeAndNotFoundIsRecognised(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/gone" {
			w.WriteHeader(404)
			_, _ = io.WriteString(w, `{"message":"Service account not found","code":"not_found"}`)
			return
		}
		w.WriteHeader(409)
		_, _ = io.WriteString(w, `{"message":"In use by 2 sites","code":"in_use"}`)
	}))
	defer srv.Close()
	c := New(&fakeTokens{tokens: []string{"t"}, scope: "dashboard:write", base: srv.URL}, "")
	err := c.Do(context.Background(), http.MethodGet, "/gone", nil, nil, nil)
	if !IsNotFound(err) {
		t.Fatalf("want not found, got %v", err)
	}
	err = c.Do(context.Background(), http.MethodDelete, "/busy", nil, nil, nil)
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Code != "in_use" || apiErr.Message != "In use by 2 sites" || IsNotFound(err) {
		t.Fatalf("got %v", err)
	}
}

func TestRedirectsAreNotFollowed(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("the bearer followed a redirect to %s", r.URL)
	}))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/steal", http.StatusFound)
	}))
	defer srv.Close()
	err := New(&fakeTokens{tokens: []string{"t"}, base: srv.URL}, "").Do(context.Background(), http.MethodGet, "/x", nil, nil, nil)
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusFound {
		t.Fatalf("got %v", err)
	}
}

func TestPathEscapesSegments(t *testing.T) {
	if got := Path("api", "acme", "service-accounts", "a/b?c"); got != "/api/acme/service-accounts/a%2Fb%3Fc" {
		t.Fatalf("got %s", got)
	}
}
