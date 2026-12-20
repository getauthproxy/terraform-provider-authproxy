data "authproxy_registered_client" "acme_cli" {
  slug = "acme-cli"
}

output "cli_client_id" {
  value = data.authproxy_registered_client.acme_cli.client_id
}
