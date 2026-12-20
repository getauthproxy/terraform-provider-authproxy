data "authproxy_access_policy" "engineering" {
  slug = "engineering"
}

output "engineering_allows_everyone" {
  value = data.authproxy_access_policy.engineering.allows_everyone
}
