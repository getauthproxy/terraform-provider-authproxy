data "authproxy_workload_identity_presets" "all" {}

output "preset_ids" {
  value = [for p in data.authproxy_workload_identity_presets.all.presets : p.id]
}
