variable "wiki_token" {
  type      = string
  sensitive = true
  ephemeral = true
}

# An MCP server with a bearer token (write-only: never in state).
resource "authproxy_mcp_server" "wiki" {
  name             = "Wiki"
  url              = "https://wiki.example.com/mcp"
  auth_type        = "bearer"
  token_wo         = var.wiki_token
  token_wo_version = 1 # bump to send a new token
  identity_headers = true
  identity_jwt     = false
}

# A REST API from its OpenAPI spec; its operations become tools.
# `spec_document = file("${path.module}/billing.openapi.yaml")` sends the document itself instead.
resource "authproxy_mcp_server" "billing" {
  name     = "Billing API"
  kind     = "openapi"
  spec_url = "https://billing.example.com/openapi.json"
  tool_filter = {
    mode  = "deny"
    tools = ["deleteInvoice"]
  }
}

# A private MCP server on your network, through AuthProxy Tunnel (run the connector with a key from the dashboard).
resource "authproxy_mcp_server" "internal" {
  name = "Internal tools"
  tunnel = {
    path           = "/mcp"
    local_url_hint = "http://localhost:8080"
  }
}
