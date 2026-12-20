package provider

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/getauthproxy/terraform-provider-authproxy/internal/client"
)

// requiredOperations: every registry operation this provider calls (ADR-067 §10). The monorepo's contract run checks
// that it equals the operations the provider's end-to-end tests call, and records them with their fields in the
// dashboard's terraform-contract.json.
//
//go:embed required-operations.json
var requiredOperationsJSON []byte

func requiredOperations() []string {
	var ops []string
	if err := json.Unmarshal(requiredOperationsJSON, &ops); err != nil {
		panic("required-operations.json: " + err.Error())
	}
	return ops
}

// checkOperations reads AuthProxy's operation index at configure time: an operation this provider calls and AuthProxy
// doesn't have fails the plan before any change, naming them. A changed registry hash is no error (additive changes
// happen weekly), so the index's hash isn't read.
func checkOperations(ctx context.Context, c *client.Client, apiBase string) error {
	var index struct {
		Operations []struct {
			OperationID string `json:"operationId"`
		} `json:"operations"`
	}
	if err := c.Do(ctx, http.MethodGet, client.Path("api", "_manifest"), url.Values{"index": {"true"}}, nil, &index); err != nil {
		return fmt.Errorf("reading AuthProxy's operation index: %w", err)
	}
	have := map[string]bool{}
	for _, o := range index.Operations {
		have[o.OperationID] = true
	}
	var missing []string
	for _, op := range requiredOperations() {
		if !have[op] {
			missing = append(missing, op)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	sort.Strings(missing)
	return fmt.Errorf("AuthProxy at %s doesn't have the operations %s that this provider version calls: it renamed or "+
		"removed them (upgrade the provider), or it is older than this provider (pin an earlier provider version). "+
		"Nothing was changed", apiBase, strings.Join(missing, ", "))
}
