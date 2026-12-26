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

// expectVersion adds the version to an update's body. A state without one was written by an older provider and never
// refreshed since (-refresh=false): what it would undo can't be told, so the update stops.
func expectVersion(ctx context.Context, p privateGetter, body map[string]any) error {
	v := knownVersion(ctx, p)
	if v == "" {
		return errNoVersion
	}
	body["expectedUpdatedAt"] = v
	return nil
}

var errNoVersion = errors.New("this state was written by an older version of the provider and wasn't refreshed since, so " +
	"Terraform can't tell whether somebody changed this meanwhile. Nothing was written: run it again without -refresh=false")

var errChangedMeanwhile = errors.New("changed since Terraform last read it")

const changedAdvice = "Run `terraform plan` again: it reads the current values and shows what this configuration would " +
	"change back. To keep the other change, put it in the configuration first. If the new plan shows nothing of it, the " +
	"change was one Terraform doesn't manage, such as a rotated secret: apply again. (With -refresh=false, or a plan file " +
	"saved earlier, make a new plan.)"

// partlyWritten marks a failure after an earlier write of the same update passed.
type partlyWritten struct{ error }

func (e partlyWritten) Unwrap() error { return e.error }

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
	var e *client.APIError
	if errors.As(err, &e) && e.Retried {
		return fmt.Sprintf("AuthProxy answered a first attempt of this write as unavailable, and refused the second as made on an "+
			"older version (%s). Either the first attempt was applied after all, or somebody else changed this. %s", err, changedAdvice)
	}
	wrote := "Nothing was written here."
	if errors.As(err, new(partlyWritten)) {
		wrote = "Some settings of this resource were already written, and the state has them."
	}
	return fmt.Sprintf("Somebody changed this in AuthProxy (the dashboard, the CLI or another Terraform run) after Terraform "+
		"last read it (%s). %s %s", err, wrote, changedAdvice)
}

// sameVersion: an error when the entity's version isn't the last read's (for an update that takes none).
func sameVersion(ctx context.Context, p privateGetter, updatedAt *string) error {
	now := neverUpdated
	if updatedAt != nil && *updatedAt != "" {
		now = *updatedAt
	}
	switch knownVersion(ctx, p) {
	case "":
		return errNoVersion
	case now:
		return nil
	default:
		return changedMeanwhile([]string{"its last change is of " + now})
	}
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
