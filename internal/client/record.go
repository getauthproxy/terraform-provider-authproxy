package client

// The contract recording (ADR-067 §10): with AUTHPROXY_TF_CONTRACT_RECORD set to a file, every call appends one JSON
// line naming the fields the provider sent and the answer's fields it decoded: no body or query value, but the path is
// the concrete one, so it holds the organization's and the objects' slugs. The monorepo's contract
// run (`make test-terraform-provider` with TF_CONTRACT_SNAPSHOT) turns these lines into the dashboard's
// terraform-contract.json, which fails a dashboard test when the registry removes or renames anything the provider uses.

import (
	"encoding/json"
	"net/url"
	"os"
	"sort"
	"sync"
)

// RecordEnv names the recording file.
const RecordEnv = "AUTHPROXY_TF_CONTRACT_RECORD"

// Call is one recorded line.
type Call struct {
	Method string `json:"method"`
	// Path is the concrete path ("/api/acme/sites/admin"), slugs included; the contract run maps it to an operation.
	Path   string   `json:"path"`
	Status int      `json:"status"`
	Query  []string `json:"query"`
	// Sent: the request body's field paths ("rules.emails", "tools[].name"). Read: the answer's field paths that the
	// provider's decoding target has (a field AuthProxy sends but the provider ignores is not in it).
	Sent []string `json:"sent"`
	Read []string `json:"read"`
}

var recordMu sync.Mutex

// record appends the call to the recording file, when one is set. A failure to record is ignored: it never changes
// what the provider does.
func record(method, path string, query url.Values, payload []byte, status int, answer []byte, out any) {
	file := os.Getenv(RecordEnv)
	if file == "" {
		return
	}
	c := Call{Method: method, Path: path, Status: status, Query: []string{}, Sent: fieldPaths(payload), Read: []string{}}
	for k := range query {
		c.Query = append(c.Query, k)
	}
	sort.Strings(c.Query)
	if out != nil && status >= 200 && status <= 299 {
		decoded, err := json.Marshal(out)
		if err == nil {
			c.Read = intersect(fieldPaths(answer), fieldPaths(decoded))
		}
	}
	line, err := json.Marshal(c)
	if err != nil {
		return
	}
	recordMu.Lock()
	defer recordMu.Unlock()
	f, err := os.OpenFile(file, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(append(line, '\n'))
}

// fieldPaths: every object key path in a JSON document, sorted; array elements are "[]".
func fieldPaths(doc []byte) []string {
	out := []string{}
	if len(doc) == 0 {
		return out
	}
	var v any
	if json.Unmarshal(doc, &v) != nil {
		return out
	}
	seen := map[string]bool{}
	var walk func(prefix string, v any)
	walk = func(prefix string, v any) {
		switch v := v.(type) {
		case map[string]any:
			for k, e := range v {
				p := k
				if prefix != "" {
					p = prefix + "." + k
				}
				seen[p] = true
				walk(p, e)
			}
		case []any:
			for _, e := range v {
				walk(prefix+"[]", e)
			}
		}
	}
	walk("", v)
	for p := range seen {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

func intersect(a, b []string) []string {
	in := map[string]bool{}
	for _, x := range b {
		in[x] = true
	}
	out := []string{}
	for _, x := range a {
		if in[x] {
			out = append(out, x)
		}
	}
	return out
}
