data "authproxy_service_account" "deploy" {
  slug = "deploy"
}

output "deploy_scopes" {
  value = data.authproxy_service_account.deploy.scopes
}
