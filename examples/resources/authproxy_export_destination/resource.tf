variable "siem_url" {
  type      = string
  sensitive = true
  ephemeral = true
}

variable "otel_api_key" {
  type      = string
  sensitive = true
  ephemeral = true
}

# Sign-ins and changes in the organization, to a security tool that takes signed webhooks.
resource "authproxy_export_destination" "siem" {
  slug           = "siem"
  name           = "SIEM"
  datasets       = ["signins", "audit"]
  url_wo         = var.siem_url
  url_wo_version = 1
}

# Tool calls as OpenTelemetry logs.
resource "authproxy_export_destination" "otel" {
  slug     = "otel"
  name     = "OpenTelemetry"
  type     = "otlp"
  datasets = ["tools"]
  url_wo   = "https://otel.example.com"
  headers  = [{ name = "x-api-key", value_wo = var.otel_api_key }]

  headers_wo_version = 1
}
