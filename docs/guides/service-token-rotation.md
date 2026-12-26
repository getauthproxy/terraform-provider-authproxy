---
page_title: "Rotate a service token"
subcategory: ""
description: |-
  Replace a service account's token before it ends, without a gap: two tokens overlap, and Terraform warns in time.
---

# Rotate a service token

First ask whether you need a token at all. A CI job or a cloud workload can use its own short-lived token instead
([`authproxy_service_account_workload_identity`](../resources/service_account_workload_identity)): nothing to store, nothing
to rotate.

Terraform doesn't make service tokens. A token it made would be readable in its state, by everyone who can read the state,
for as long as the token works. Terraform manages the account and its sites, and warns before a token ends:

```terraform
data "authproxy_service_account_tokens" "deploy" {
  service_account = "deploy"
}

# Every plan and apply warns from 14 days before a token ends.
check "deploy_tokens" {
  assert {
    condition = alltrue([
      for t in data.authproxy_service_account_tokens.deploy.tokens :
      t.expires_at == null ? true : timecmp(t.expires_at, timeadd(plantimestamp(), "336h")) > 0
    ])
    error_message = "A token of the service account \"deploy\" ends within 14 days, or has ended: make the next one, then revoke it."
  }
}
```

A failed `check` is a warning: it blocks nothing. Run a plan on a schedule and look at its warnings.

## Without a gap

A service account can have several tokens. Both work during the change, so nothing is refused:

1. **Make the next one**, with an end date after the old one's:

   ```shell
   authproxy service-accounts mint-token --org acme --sa deploy --name deploy-2027-q2 --expires-in-days 90
   ```

   The token is shown once. Put it straight into the secret store that your client reads.
2. **Switch the client** to it. A client with several instances can take its time: the old token still works.
3. **Check that the old one is no longer used**: its `last_used_at` stops moving (it is updated from time to time, not on
   every call).

   ```shell
   terraform apply -refresh-only
   ```
4. **Revoke the old one**, with its `id` from the data source:

   ```shell
   authproxy service-accounts revoke-token --org acme --sa deploy --token-id <id>
   ```

## Example: a pipeline

A GitHub Actions job that calls an API behind AuthProxy with a token from the repository's secrets:

```yaml
jobs:
  report:
    runs-on: ubuntu-latest
    steps:
      - env:
          AUTHPROXY_TOKEN: ${{ secrets.AUTHPROXY_TOKEN }}
        run: curl --fail -H "Authorization: Bearer $AUTHPROXY_TOKEN" https://api-x7k9.on.authproxy.app/report
```

The rotation is steps 1 to 4 above, where step 2 is one command that asks for the new token and replaces the secret:

```shell
gh secret set AUTHPROXY_TOKEN --repo acme/reports
```

Jobs that already run go on with the old token, new ones start with the new one, and nothing fails in between: revoke the old
token only when the last of the old jobs has ended. This same job needs no token at all with a workload identity.

## In time

Start early enough: the example above warns 14 days ahead, and AuthProxy emails its owners and admins 14 days and 1 day
before a token ends. An ended token stays in the list, so the check goes on warning until you revoke it.
