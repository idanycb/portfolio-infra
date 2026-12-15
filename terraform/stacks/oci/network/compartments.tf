locals {
  parent_compartment_name = "portfolio"
  child_compartment_names = { network = "network", app = "app" }
}

# The runner cannot list the tenancy root directly.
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
        alltrue([for name in values(local.child_compartment_names) : length([for c in self.compartments : c if c.name == name && c.compartment_id == parent.id]) == 1])
      ]) == 1
      error_message = "Expected exactly one active ${local.parent_compartment_name} compartment with exactly one active child for each of ${join(", ", values(local.child_compartment_names))}, all visible to this identity. Check the bootstrap stack and the runner's 'inspect compartments' grant."
    }
  }
}

locals {
  parent_compartment_id = one([
    for c in data.oci_identity_compartments.accessible.compartments : c.id
    if c.name == local.parent_compartment_name && c.compartment_id == var.tenancy_ocid
  ])
  compartment_ids = {
    for key, name in local.child_compartment_names : key => one([
      for c in data.oci_identity_compartments.accessible.compartments : c.id
      if c.name == name && c.compartment_id == local.parent_compartment_id
    ])
  }
}
