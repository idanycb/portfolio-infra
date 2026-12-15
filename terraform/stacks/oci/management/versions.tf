terraform {
  required_version = ">= 1.12.0, < 2.0.0"

  required_providers {
    oci = {
      source  = "oracle/oci"
      version = ">= 8.18.0, < 9.0.0"
    }
    tailscale = {
      source  = "tailscale/tailscale"
      version = ">= 0.21.0, < 1.0.0"
    }
  }

  backend "oci" {}
}
