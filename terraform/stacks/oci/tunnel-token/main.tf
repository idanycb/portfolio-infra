locals {
  tags = {
    "project"     = "portfolio"
    "environment" = "prod"
    "managed-by"  = "terraform"
    "stack"       = "tunnel-token"
  }

  # CI can write the network stack's remote state, and this stack is local-only. The OCIDs read from it are
  # looked up in OCI and checked below (network.tf) instead of being trusted.
  network = data.terraform_remote_state.network.outputs

  parent_compartment_name   = "portfolio"
  tunnel_compartment_name   = "tunnel"
  delivery_compartment_name = "tunnel-delivery"
  network_compartment_name  = "network"

  parent_compartment_id = one([
    for c in data.oci_identity_compartments.accessible.compartments : c.id
    if c.name == local.parent_compartment_name && c.compartment_id == var.tenancy_ocid
  ])
  tunnel_compartment_id = one([
    for c in data.oci_identity_compartments.accessible.compartments : c.id
    if c.name == local.tunnel_compartment_name && c.compartment_id == local.parent_compartment_id
  ])
  delivery_compartment_id = one([
    for c in data.oci_identity_compartments.accessible.compartments : c.id
    if c.name == local.delivery_compartment_name && c.compartment_id == local.parent_compartment_id
  ])
  network_compartment_id = one([
    for c in data.oci_identity_compartments.accessible.compartments : c.id
    if c.name == local.network_compartment_name && c.compartment_id == local.parent_compartment_id
  ])
}

data "terraform_remote_state" "network" {
  backend = "oci"
  config = {
    bucket              = "tf-state"
    namespace           = data.oci_objectstorage_namespace.this.namespace
    key                 = "network/oci/terraform.tfstate"
    region              = var.region
    config_file_profile = var.oci_profile
    auth                = "SecurityToken"
  }
}

data "oci_objectstorage_namespace" "this" {}

# The identity cannot list the tenancy root directly, so the bootstrap compartments are found by name.
data "oci_identity_compartments" "accessible" {
  compartment_id            = var.tenancy_ocid
  compartment_id_in_subtree = true
  access_level              = "ACCESSIBLE"
  state                     = "ACTIVE"

  lifecycle {
    postcondition {
      condition = length([
        for parent in self.compartments : parent
        if parent.name == local.parent_compartment_name && parent.compartment_id == var.tenancy_ocid &&
        alltrue([for name in [local.tunnel_compartment_name, local.delivery_compartment_name, local.network_compartment_name] : length([for c in self.compartments : c if c.name == name && c.compartment_id == parent.id]) == 1])
      ]) == 1
      error_message = "Expected exactly one active ${local.parent_compartment_name} compartment with exactly one active ${local.tunnel_compartment_name}, ${local.delivery_compartment_name} and ${local.network_compartment_name} child each, all visible to this identity. Check the bootstrap stack."
    }
  }
}
