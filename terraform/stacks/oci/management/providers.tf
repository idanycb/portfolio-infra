provider "oci" {
  region              = var.region
  config_file_profile = var.oci_profile
  auth                = "SecurityToken"
}

# Configured only from the environment. infra plan/apply management set
# TAILSCALE_API_KEY to a one-hour OAuth access token
# (scopes auth_keys and policy_file). The OAuth client itself never reaches Terraform.
provider "tailscale" {}
