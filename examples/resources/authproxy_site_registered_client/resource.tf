resource "authproxy_site" "agents" {
  slug        = "agents"
  name        = "Agents"
  site_type   = "mcp"
  backend_url = "https://agents.example.com/mcp"
}

resource "authproxy_registered_client" "cli" {
  name          = "Acme CLI"
  client_type   = "public"
  redirect_uris = ["http://127.0.0.1:8976/callback"]
}

resource "authproxy_site_registered_client" "cli" {
  site              = authproxy_site.agents.slug
  registered_client = authproxy_registered_client.cli.slug
}
