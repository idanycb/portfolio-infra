# The master key for the OKE cluster's Kubernetes Secrets (envelope encryption of etcd).
# https://docs.oracle.com/iaas/Content/ContEng/Tasks/contengencryptingdata.htm
# Deleting or scheduling the key for deletion makes every Secret in the cluster unreadable and the cluster
# unrecoverable, so only this stack manages it: CI and the runner group get no `manage keys` anywhere
# but the tunnel compartment, and Terraform refuses to destroy either resource.
locals {
  # The oke stack finds the key by these names (it cannot read this stack's state).
  oke_kms_vault_name = "oke-vault"
  oke_kms_key_name   = "oke-secrets-key"
}

# The DEFAULT vault is free; guards.tf allows one in the app compartment and no private vault.
resource "oci_kms_vault" "oke" {
  compartment_id = local.compartment_ids[local.compartment_keys.app]
  display_name   = local.oke_kms_vault_name
  vault_type     = "DEFAULT"
  freeform_tags  = var.freeform_tags

  lifecycle {
    prevent_destroy = true
  }
}

resource "oci_kms_key" "oke_secrets" {
  compartment_id      = local.compartment_ids[local.compartment_keys.app]
  display_name        = local.oke_kms_key_name
  management_endpoint = oci_kms_vault.oke.management_endpoint
  protection_mode     = "SOFTWARE"
  freeform_tags       = var.freeform_tags

  key_shape {
    algorithm = "AES"
    length    = 32 # bytes: AES-256
  }

  lifecycle {
    prevent_destroy = true
  }
}
