data "authproxy_mcp_server" "wiki" {
  slug = "wiki"
}

output "wiki_url" {
  value = data.authproxy_mcp_server.wiki.url
}
