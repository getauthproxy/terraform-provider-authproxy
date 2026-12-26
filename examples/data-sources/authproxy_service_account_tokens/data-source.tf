data "authproxy_service_account_tokens" "deploy" {
  service_account = "deploy"
}

# Every plan and apply warns from 14 days before a token ends.
check "deploy_tokens" {
  assert {
    condition = alltrue([
      for t in data.authproxy_service_account_tokens.deploy.tokens :
      t.expires_at == null ? true : timecmp(t.expires_at, timeadd(plantimestamp(), "336h")) > 0
    ])
    error_message = "A token of the service account \"deploy\" ends within 14 days, or has ended: make the next one, then revoke it."
  }
}
