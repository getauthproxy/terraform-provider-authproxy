package provider

// The fake API's versions (changed-meanwhile.ts in the dashboard): each entity has an `updatedAt` that every write moves;
// an update that names another one in `expectedUpdatedAt` is refused with 409, in the same step as the write. Rule lists
// have a `revision`, a hash of their content.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"time"
)

// fakeVersioned: the collections whose update takes expectedUpdatedAt, and the refusal's code (rate-limit policies have an
// updatedAt, but their update takes no version: an unknown field, as unknown-fields.ts answers).
var fakeVersioned = map[string]struct{ envelope, code string }{
	"access-policies":      {"accessPolicy", "policy_changed_concurrently"},
	"identity-providers":   {"identityProvider", "changed_concurrently"},
	"service-accounts":     {"serviceAccount", "changed_concurrently"},
	"mcp-servers":          {"mcpServer", "changed_concurrently"},
	"registered-clients":   {"registeredClient", "changed_concurrently"},
	"rate-limit-policies":  {"rateLimitPolicy", ""},
	"export-destinations":  {"exportDestination", "changed_concurrently"},
	"connection-providers": {"connectionProvider", "changed_concurrently"},
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.versionMu.Lock()
	defer f.versionMu.Unlock()
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) < 3 || fakeVersioned[parts[2]].envelope == "" {
		f.serve(w, r)
		return
	}
	kind := fakeVersioned[parts[2]]
	raw, _ := io.ReadAll(r.Body)
	refuse := func(status int, code, msg string) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]any{"message": msg, "code": code})
	}
	if r.Method == http.MethodPatch && len(parts) == 4 {
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		if v, sent := body["expectedUpdatedAt"]; sent {
			if kind.code == "" {
				refuse(422, "unknown_field", "Unknown field: expectedUpdatedAt")
				return
			}
			if v != f.updatedAt(parts[2], parts[3]) {
				refuse(409, kind.code, "Somebody changed this since you read it. Nothing was changed: read it again, then make your change.")
				return
			}
			delete(body, "expectedUpdatedAt")
			raw, _ = json.Marshal(body)
		}
	}
	r.Body = io.NopCloser(bytes.NewReader(raw))
	rec := httptest.NewRecorder()
	f.serve(rec, r)
	var out map[string]any
	if rec.Code >= 300 || json.Unmarshal(rec.Body.Bytes(), &out) != nil {
		w.WriteHeader(rec.Code)
		_, _ = w.Write(rec.Body.Bytes())
		return
	}
	stamp := func(v any) {
		if view, ok := v.(map[string]any); ok {
			slug, _ := view["slug"].(string)
			if r.Method != http.MethodGet {
				f.versions[parts[2]+"/"+slug]++
			}
			view["updatedAt"] = f.updatedAt(parts[2], slug)
		}
	}
	for _, v := range out {
		if list, ok := v.([]any); ok {
			for _, x := range list {
				stamp(x)
			}
		}
	}
	stamp(out[kind.envelope])
	w.WriteHeader(rec.Code)
	_ = json.NewEncoder(w).Encode(out)
}

func (f *fakeAPI) updatedAt(collection, slug string) string {
	return time.Date(2026, 12, 1, 0, 0, 0, f.versions[collection+"/"+slug]*1e6, time.UTC).Format("2006-01-02T15:04:05.000Z")
}

// fakeRevision: the version of a list (revisionOf: 8 bytes of a SHA-256).
func fakeRevision(rules any) string {
	raw, _ := json.Marshal(rules)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:8])
}

// staleRevision: whether a rule write names another version than the stored list's.
func staleRevision(body map[string]any, stored any) bool {
	v, sent := body["revision"]
	return sent && fmt.Sprint(v) != fakeRevision(stored)
}
