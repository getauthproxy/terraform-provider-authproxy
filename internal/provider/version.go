package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"

	"github.com/getauthproxy/terraform-provider-authproxy/internal/client"
)

// Terraform never undoes somebody's change unseen. A refresh shows what changed in the dashboard and the plan shows what an
// apply would change back; a change made after that refresh would be overwritten without anybody having seen it. So every
// update names, or compares with, what the last refresh read:
//   - the organization entities send `expectedUpdatedAt` (the version the last read or write saw, in private state: an
//     attribute would show as a change on every plan), and AuthProxy refuses the write in the same statement;
//   - rule lists send `revision`;
//   - what has no version in the API (a site's settings, attachments, rate-limit policies) is read again right before the
//     write and compared with the state.
//
// All end in the same error (changedMeanwhile), with nothing written.

// privVersion: the private state key of an entity's `updatedAt`.
const privVersion = "updated_at"

// neverUpdated: how AuthProxy names the version of an entity whose `updatedAt` is null.
const neverUpdated = "never"

// keepVersion records the version a read or a write saw.
func keepVersion(ctx context.Context, p privateSetter, updatedAt *string) diag.Diagnostics {
	v := neverUpdated
	if updatedAt != nil && *updatedAt != "" {
		v = *updatedAt
	}
	raw, _ := json.Marshal(v)
	return p.SetKey(ctx, privVersion, raw)
}

// knownVersion: the version the last read saw; "" for a state an older provider wrote and nothing refreshed since.
func knownVersion(ctx context.Context, p privateGetter) string {
	var v string
	if raw, diags := p.GetKey(ctx, privVersion); !diags.HasError() && len(raw) > 0 {
		_ = json.Unmarshal(raw, &v)
	}
	return v
}

// expectVersion adds the version to an update's body.
func expectVersion(ctx context.Context, p privateGetter, body map[string]any) {
	if v := knownVersion(ctx, p); v != "" {
		body["expectedUpdatedAt"] = v
	}
}

var errChangedMeanwhile = errors.New("changed since Terraform last read it")

const changedAdvice = "Nothing was written here. Run `terraform plan` again: it reads the current values and shows what this " +
	"configuration would change back. To keep the other change, put it in the configuration first. (With -refresh=false, or a " +
	"plan file saved earlier, make a new plan.)"

// changedMeanwhile: the refusal when AuthProxy holds something else than the last refresh read; what names the attributes.
func changedMeanwhile(what []string) error {
	sort.Strings(what)
	return fmt.Errorf("%w: %s", errChangedMeanwhile, strings.Join(what, ", "))
}

// isChanged: AuthProxy's own refusals of an old version (changed_concurrently, tool_rules_changed_concurrently, …), or ours.
func isChanged(err error) bool {
	var e *client.APIError
	return errors.Is(err, errChangedMeanwhile) ||
		(errors.As(err, &e) && e.Status == http.StatusConflict && strings.HasSuffix(e.Code, "changed_concurrently"))
}

// changedDetail: the diagnostic's text for such a refusal.
func changedDetail(err error) string {
	return fmt.Sprintf("Somebody changed this in AuthProxy (the dashboard, the CLI or another Terraform run) after Terraform "+
		"last read it (%s). %s", err, changedAdvice)
}

// sameVersion: an error when the entity's version isn't the last read's (for an update that takes none).
func sameVersion(ctx context.Context, p privateGetter, updatedAt *string) error {
	now := neverUpdated
	if updatedAt != nil && *updatedAt != "" {
		now = *updatedAt
	}
	if v := knownVersion(ctx, p); v != "" && v != now {
		return changedMeanwhile([]string{"its last change is of " + now})
	}
	return nil
}

// attributeValues: one attribute as the last refresh put it in state, as AuthProxy holds it now, and as planned.
type attributeValues struct {
	name             string
	state, now, plan attr.Value
}

// changedAttributes: an error naming the attributes AuthProxy now holds differently from the state, except those that
// already are what the plan wants (somebody made the same change: nothing is undone).
func changedAttributes(values []attributeValues) error {
	var changed []string
	for _, v := range values {
		if !v.now.Equal(v.state) && !v.now.Equal(v.plan) {
			changed = append(changed, v.name)
		}
	}
	if len(changed) == 0 {
		return nil
	}
	return changedMeanwhile(changed)
}
