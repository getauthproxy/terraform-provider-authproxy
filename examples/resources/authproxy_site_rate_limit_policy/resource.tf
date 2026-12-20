resource "authproxy_site" "api" {
  slug        = "internal-api"
  name        = "Internal API"
  site_type   = "api"
  backend_url = "https://api.internal.example.com"
}

resource "authproxy_rate_limit_policy" "per_caller" {
  name                = "Per caller"
  requests_per_minute = 60
  requests_per_day    = 10000
}

resource "authproxy_rate_limit_policy" "site_total" {
  name                = "Site total"
  requests_per_minute = 1000
}

# One policy per scope: each caller's own bucket, and the site's total bearer traffic.
resource "authproxy_site_rate_limit_policy" "caller" {
  site   = authproxy_site.api.slug
  scope  = "caller"
  policy = authproxy_rate_limit_policy.per_caller.slug
}

resource "authproxy_site_rate_limit_policy" "site" {
  site   = authproxy_site.api.slug
  scope  = "site"
  policy = authproxy_rate_limit_policy.site_total.slug
}
