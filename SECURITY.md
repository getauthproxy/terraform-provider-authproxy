# Security policy

Please report vulnerabilities privately, through GitHub's
[private vulnerability reporting](https://github.com/getauthproxy/terraform-provider-authproxy/security/advisories/new)
or by email to hello@authproxy.app with "Security" in the subject. Don't open a public issue. The organization-wide
policy (scope, response times, safe harbour) is in
[getauthproxy/.github](https://github.com/getauthproxy/.github/blob/main/SECURITY.md).

## What the provider guarantees

These are bugs if they don't hold; reports are welcome.

- **No stored credential.** There is no token argument or variable. The provider gets a short-lived access token
  from the AuthProxy CLI (`authproxy auth print-access-token`) and keeps it in memory for the run only. It never
  reads or writes the CLI's credentials file, so it can't spend or leak the refresh token.
- **The shell can't switch accounts.** The CLI runs with the environment and profile from the provider's
  configuration, without the shell's `AUTHPROXY_ENV` / `AUTHPROXY_PROFILE`, and a token for another environment or
  profile is refused.
- **The token goes to one place.** Only to the API origin of the sign-in it came from (https, or http on loopback
  for local tests), never to a host from Terraform configuration, and never across a redirect.
- **Nothing secret in state or logs.** No token in state, plan output, diagnostics or logs. Generated credentials
  are not managed by Terraform.
- **Read-only sign-ins can't write.** A sign-in without `dashboard:write` plans, and is refused before any write
  request is sent.
- **Terminal-safe errors.** Text from the CLI is stripped of control characters before it reaches a diagnostic.

## Supported versions

The latest release (v0.1.0 since 2026-12-20, `getauthproxy/authproxy` on the Terraform Registry).
