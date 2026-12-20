resource "authproxy_rate_limit_policy" "ci" {
  name                = "CI callers"
  description         = "Each CI job's own bucket"
  requests_per_minute = 120
  requests_per_day    = 50000
}

# Used by a service account here; sites and tools use it through
# authproxy_site_rate_limit_policy and authproxy_site_tool_rate_limit_policy.
resource "authproxy_service_account" "ci" {
  name              = "CI"
  rate_limit_policy = authproxy_rate_limit_policy.ci.slug
}
