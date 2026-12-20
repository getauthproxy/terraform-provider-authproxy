package client

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// With AUTHPROXY_TF_CONTRACT_RECORD set, each call appends the field paths sent and the answer's field paths the
// decoding target has (not the ones it ignores), and never a value; a refused call records what was sent.
func TestDoRecordsFieldNamesOnly(t *testing.T) {
	file := filepath.Join(t.TempDir(), "calls.jsonl")
	t.Setenv(RecordEnv, file)
	refuse := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if refuse {
			w.WriteHeader(409)
			_, _ = io.WriteString(w, `{"message":"taken","code":"conflict"}`)
			return
		}
		_, _ = io.WriteString(w, `{"site":{"slug":"admin-value","rules":{"emails":["a@b.c"]},"tools":[{"name":"t1","extra":1}],"ignored":"x"},"other":true}`)
	}))
	defer srv.Close()
	c := New(&fakeTokens{tokens: []string{"ap_at_1"}, scope: "dashboard:read dashboard:write", base: srv.URL}, "test")
	var out struct {
		Site struct {
			Slug  string `json:"slug"`
			Rules *struct {
				Emails []string `json:"emails"`
			} `json:"rules"`
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
		} `json:"site"`
	}
	body := map[string]any{"name": "secret-value", "rules": map[string]any{"emails": []any{"x@y.z"}}, "tools": []any{map[string]any{"name": "n"}}}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(c.Do(context.Background(), http.MethodPatch, "/api/acme/sites/admin", url.Values{"confirm": {"admin"}}, body, &out))
	refuse = true
	if err := c.Do(context.Background(), http.MethodPost, "/api/acme/sites", nil, map[string]any{"slug": "s"}, &out); err == nil {
		t.Fatal("want the 409")
	}
	raw, err := os.ReadFile(file)
	must(err)
	if st, err := os.Stat(file); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("recording mode: %v %v", st.Mode(), err)
	}
	for _, v := range []string{"secret-value", "admin-value", "a@b.c", "x@y.z", "t1"} {
		if strings.Contains(string(raw), v) {
			t.Fatalf("a value is in the recording: %s", raw)
		}
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 2 {
		t.Fatalf("lines: %q", lines)
	}
	var first, second Call
	must(json.Unmarshal([]byte(lines[0]), &first))
	must(json.Unmarshal([]byte(lines[1]), &second))
	want := Call{Method: "PATCH", Path: "/api/acme/sites/admin", Status: 200, Query: []string{"confirm"},
		Sent: []string{"name", "rules", "rules.emails", "tools", "tools[].name"},
		Read: []string{"site", "site.rules", "site.rules.emails", "site.slug", "site.tools", "site.tools[].name"}}
	if !reflect.DeepEqual(first, want) {
		t.Fatalf("recorded %+v\nwant     %+v", first, want)
	}
	if second.Status != 409 || !reflect.DeepEqual(second.Sent, []string{"slug"}) || len(second.Read) != 0 {
		t.Fatalf("refused call: %+v", second)
	}
}

// Without the variable nothing is written anywhere.
func TestDoRecordsNothingByDefault(t *testing.T) {
	t.Setenv(RecordEnv, "")
	dir := t.TempDir()
	t.Chdir(dir)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, `{}`) }))
	defer srv.Close()
	c := New(&fakeTokens{tokens: []string{"t"}, scope: "dashboard:read", base: srv.URL}, "test")
	var out map[string]any
	if err := c.Do(context.Background(), http.MethodGet, "/api/orgs", nil, nil, &out); err != nil {
		t.Fatal(err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("files written: %v", entries)
	}
}
