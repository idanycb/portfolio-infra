# `infra rotate-secret` manages the OAuth client to keep its secret out of Terraform state.

data "oci_identity_domains" "default" {
  compartment_id = var.tenancy_ocid
  display_name   = "Default"
}

locals {
  domain_url = one(data.oci_identity_domains.default.domains[*].url)

  github_issuer   = "https://token.actions.githubusercontent.com"
  github_audience = local.domain_url
  github_ref      = "refs/heads/${var.github_branch}"

  rpst_resource_type = "github-actions-terraform"

  # OCI allows three GitHub claims per token.
  ci_claims = {
    ext_repository_id = var.github_repository_id
    ext_environment   = var.github_environment
    ext_ref           = local.github_ref
  }
}

resource "oci_identity_domains_identity_propagation_trust" "github" {
  idcs_endpoint = local.domain_url
  schemas       = ["urn:ietf:params:scim:schemas:oracle:idcs:IdentityPropagationTrust"]
  name          = "github-actions"
  description   = "GitHub Actions OIDC tokens become RPSTs carrying the repository, environment and ref."
  type          = "JWT"
  active        = true

  issuer              = local.github_issuer
  public_key_endpoint = "${local.github_issuer}/.well-known/jwks"
  client_claim_name   = "aud"
  client_claim_values = [local.github_audience]

  subject_type           = "Resource"
  allow_impersonation    = true
  impersonating_resource = local.rpst_resource_type

  claim_validations {
    name  = "repository_id"
    value = var.github_repository_id
  }
  claim_validations {
    name  = "environment"
    value = var.github_environment
  }

  claim_propagations = keys(local.ci_claims)

  lifecycle {
    precondition {
      condition     = local.domain_url != null
      error_message = "Exactly one identity domain named 'Default' must exist in the tenancy."
    }
    ignore_changes = [oauth_clients]
  }
}
