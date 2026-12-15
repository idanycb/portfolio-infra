locals {
  compartment_keys = {
    parent    = "PORTFOLIO-CMP"
    network   = "NETWORK-CMP"
    app       = "APP-CMP"
    terraform = "TERRAFORM-CMP"
  }
}

module "compartments" {
  source = "github.com/oci-landing-zones/terraform-oci-modules-iam//compartments?ref=v0.3.5"

  tenancy_ocid = var.tenancy_ocid

  compartments_configuration = {
    default_parent_id     = var.tenancy_ocid
    default_freeform_tags = var.freeform_tags
    # Destroying the stack only removes compartments from state; OCI keeps them.
    enable_delete = false

    compartments = {
      (local.compartment_keys.parent) = {
        name        = var.parent_compartment_name
        description = "Portfolio infrastructure boundary."
        children = {
          (local.compartment_keys.network) = {
            name        = "network"
            description = "VCN, subnets, gateways, NSGs, load balancers."
          }
          (local.compartment_keys.app) = {
            name        = "app"
            description = "Compute instances and their volumes."
          }
          (local.compartment_keys.terraform) = {
            name        = "terraform"
            description = "Terraform state bucket. Kept apart from workloads."
          }
        }
      }
    }
  }
}

locals {
  compartment_ids = { for k, v in module.compartments.compartments : k => v.id }
}
