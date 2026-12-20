data "authproxy_rate_limit_policy" "ci_callers" {
  slug = "ci-callers"
}

output "ci_requests_per_minute" {
  value = data.authproxy_rate_limit_policy.ci_callers.requests_per_minute
}
