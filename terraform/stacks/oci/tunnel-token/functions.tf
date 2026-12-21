locals {
  function_memory_mb = 256

  # The Functions API takes the image as repo:tag and the digest as a separate field; it rejects a repo@sha256 name.
  # The variables hold repo:tag@sha256:digest, so the pull is pinned and the name stays valid.
  rotate_image_parts = split("@", var.rotate_image)
  token_image_parts  = split("@", var.token_image)
}

# Always Free: one application and one function per compartment, no provisioned concurrency (bootstrap quotas).
# GENERIC_ARM runs the arm64 images `infra functions-push` builds.
resource "oci_functions_application" "rotate" {
  compartment_id             = local.tunnel_compartment_id
  display_name               = "tunnel-rotate"
  shape                      = "GENERIC_ARM"
  subnet_ids                 = [data.oci_core_subnet.functions.id]
  network_security_group_ids = [data.oci_core_network_security_group.tunnel_functions.id]
  freeform_tags              = local.tags
}

resource "oci_functions_application" "delivery" {
  compartment_id             = local.delivery_compartment_id
  display_name               = "tunnel-delivery"
  shape                      = "GENERIC_ARM"
  subnet_ids                 = [data.oci_core_subnet.functions.id]
  network_security_group_ids = [data.oci_core_network_security_group.tunnel_functions.id]
  freeform_tags              = local.tags
}

resource "oci_functions_function" "rotate" {
  application_id     = oci_functions_application.rotate.id
  display_name       = "tunnel-rotate"
  image              = local.rotate_image_parts[0]
  image_digest       = local.rotate_image_parts[1]
  memory_in_mbs      = local.function_memory_mb
  timeout_in_seconds = 60
  freeform_tags      = local.tags

  # The function finds its secrets by name inside this vault and compartment. CLUSTER_EGRESS_IP is the one
  # public IP legitimate connectors connect from (looked up in OCI, not read from remote state); the function evicts any connector that doesn't.
  config = {
    VAULT_ID              = oci_kms_vault.this.id
    SECRET_COMPARTMENT_ID = local.tunnel_compartment_id
    CLUSTER_EGRESS_IP     = local.nat_gateway_public_ip
  }
}

resource "oci_functions_function" "token" {
  application_id     = oci_functions_application.delivery.id
  display_name       = "tunnel-token"
  image              = local.token_image_parts[0]
  image_digest       = local.token_image_parts[1]
  memory_in_mbs      = local.function_memory_mb
  timeout_in_seconds = 30
  freeform_tags      = local.tags

  # METRIC_COMPARTMENT_ID is where /version publishes the token's age, for the overdue alarm (alerts.tf).
  config = {
    VAULT_ID              = oci_kms_vault.this.id
    METRIC_COMPARTMENT_ID = local.tunnel_compartment_id
  }
}
