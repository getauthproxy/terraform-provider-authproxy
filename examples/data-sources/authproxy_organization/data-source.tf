# The provider's organization (or `slug = "..."` for another one you belong to).
data "authproxy_organization" "current" {}

output "my_role" {
  value = data.authproxy_organization.current.role
}
