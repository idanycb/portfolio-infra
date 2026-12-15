data "oci_objectstorage_namespace" "this" {}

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

data "oci_identity_availability_domains" "this" {
  compartment_id = var.tenancy_ocid
}

# Minimal: the router only runs tailscaled, and the router VM has 1 GB.
# 24.04 because cloud-init installs Tailscale from its "noble" repository.
data "oci_core_images" "ubuntu" {
  compartment_id           = local.compartment_id
  operating_system         = "Canonical Ubuntu"
  operating_system_version = "24.04 Minimal"
  shape                    = local.shape
  sort_by                  = "TIMECREATED"
  sort_order               = "DESC"
  state                    = "AVAILABLE"
}
