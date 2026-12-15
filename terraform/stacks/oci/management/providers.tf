provider "oci" {
  region              = var.region
  config_file_profile = var.oci_profile
  auth                = "SecurityToken"
}

# Configured only from the environment, never from variables or state. Export either
# TAILSCALE_OAUTH_CLIENT_ID + TAILSCALE_OAUTH_CLIENT_SECRET (scopes: policy_file, auth_keys)
# or TAILSCALE_API_KEY, plus TAILSCALE_TAILNET (defaults to the key's own tailnet).
provider "tailscale" {}
