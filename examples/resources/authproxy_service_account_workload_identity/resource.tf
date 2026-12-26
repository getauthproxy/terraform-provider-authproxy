resource "authproxy_service_account" "deploy" {
  slug = "deploy"
  name = "Deploy"
}

# GitHub Actions, production deployments of one repository. No stored secret: the job exchanges its own token.
resource "authproxy_service_account_workload_identity" "github" {
  service_account = authproxy_service_account.deploy.slug
  name            = "GitHub Actions, production"
  preset          = "github-actions"
  fields = {
    repositoryOwnerId = "123456" # gh api orgs/OWNER --jq .id
    repositoryId      = "456789" # gh api repos/OWNER/REPO --jq .id
    environment       = "production"
  }

  # A change makes a new identity: add it before the old one goes, so that running jobs never lack one.
  lifecycle {
    create_before_destroy = true
  }
}

# Any other OpenID Connect issuer, with its conditions written out.
resource "authproxy_service_account_workload_identity" "cluster" {
  service_account = authproxy_service_account.deploy.slug
  name            = "Kubernetes, namespace jobs"
  issuer          = "https://oidc.example.com/clusters/main"
  audience        = "https://agents.example.com"
  subject_pattern = "system:serviceaccount:jobs:*"
}
