import {
  to = authproxy_site_service_account.deploy
  identity = {
    organization    = "acme"
    site            = "internal-api"
    service_account = "deploy-pipeline"
  }
}
