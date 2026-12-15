provider "oci" {
  region              = var.region
  config_file_profile = var.oci_profile
  auth                = "SecurityToken"
  # OCI's root tag defaults stamp these on every new resource, and the landing-zone modules send an
  # empty defined_tags map, so without this every plan tries to strip them (which needs tag-namespace rights).
  ignore_defined_tags = ["Oracle-Tags.CreatedBy", "Oracle-Tags.CreatedOn"]
}

# Configured only from the environment. infra plan/apply management set
# TAILSCALE_API_KEY to a one-hour OAuth access token
# (scopes auth_keys and policy_file). The OAuth client itself never reaches Terraform.
provider "tailscale" {}
