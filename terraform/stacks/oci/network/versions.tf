terraform {
  required_version = ">= 1.12.0, < 2.0.0"

  required_providers {
    oci = {
      source  = "oracle/oci"
      version = ">= 8.18.0, < 9.0.0"
    }
    # The networking module creates a time_sleep and needs this provider.
    time = {
      source  = "hashicorp/time"
      version = ">= 0.13.0, < 1.0.0"
    }
  }

  backend "oci" {}
}
