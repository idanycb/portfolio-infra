locals {
  group_key = "TERRAFORM-RUNNERS-GROUP"
}

module "groups" {
  source = "github.com/oci-landing-zones/terraform-oci-modules-iam//groups?ref=v0.3.5"

  tenancy_ocid = var.tenancy_ocid

  groups_configuration = {
    default_freeform_tags = var.freeform_tags
    groups = {
      (local.group_key) = {
        name        = var.group_name
        description = "Terraform identities for the portfolio compartments."
      }
    }
  }
}

# The identity domain sign-on policy enforces MFA.
resource "oci_identity_user" "local" {
  compartment_id = var.tenancy_ocid
  name           = var.terraform_local_user_name
  description    = "Interactive Terraform runs for the portfolio stacks. Session tokens only."
  email          = var.terraform_local_email
  freeform_tags  = var.freeform_tags
}

resource "oci_identity_user_capabilities_management" "local" {
  user_id = oci_identity_user.local.id

  can_use_console_password     = true
  can_use_api_keys             = false
  can_use_auth_tokens          = false
  can_use_customer_secret_keys = false
  can_use_smtp_credentials     = false
}

resource "oci_identity_user_group_membership" "local" {
  group_id = module.groups.groups[local.group_key].id
  user_id  = oci_identity_user.local.id
}
