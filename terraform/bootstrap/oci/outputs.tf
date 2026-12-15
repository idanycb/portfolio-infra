output "state_bucket" {
  description = "Object Storage location of the downstream stacks' state."
  value = {
    namespace = data.oci_objectstorage_namespace.this.namespace
    bucket    = oci_objectstorage_bucket.state.name
  }
}

output "local_state_bucket" {
  description = "Bucket for the local-only stacks' state. CI has no access to it."
  value       = oci_objectstorage_bucket.local_state.name
}

output "terraform_local_user_id" {
  description = "OCID of terraform-local."
  value       = oci_identity_user.local.id
}

output "github_ci" {
  description = "Non-secret settings the GitHub workflow needs for the token exchange."
  value = {
    repository_id = var.github_repository_id
    environment   = var.github_environment
    branch        = var.github_branch
    audience      = local.github_audience
    domain_url    = local.domain_url
    trust_id      = oci_identity_domains_identity_propagation_trust.github.id
    resource_type = local.rpst_resource_type
    tenancy_ocid  = var.tenancy_ocid
    region        = var.region
  }
}
