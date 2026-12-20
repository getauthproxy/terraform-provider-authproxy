terraform {
  required_version = ">= 1.11"
  required_providers {
    authproxy = {
      source = "getauthproxy/authproxy"
    }
  }
}

# Sign in first with the AuthProxy CLI: `authproxy login` (add --staging or --profile <name> to match below).
# The provider has no token argument: it asks the CLI for an access token on each run.
provider "authproxy" {
  organization = "acme" # or AUTHPROXY_ORGANIZATION; each resource can override it
  # environment = "staging"            # prod (default) or staging; or AUTHPROXY_ENV
  # profile     = "work"               # a CLI sign-in (`authproxy login --profile work`); or AUTHPROXY_PROFILE
  # cli_path    = "/opt/bin/authproxy" # or AUTHPROXY_CLI, when it isn't `authproxy` on your PATH
}
