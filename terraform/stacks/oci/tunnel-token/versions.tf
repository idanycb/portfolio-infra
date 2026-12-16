terraform {
  required_version = ">= 1.12.0, < 2.0.0"

  required_providers {
    oci = {
      source  = "oracle/oci"
      version = ">= 8.18.0, < 9.0.0"
    }
    # Generates the throwaway public key the gateway starts with, until `infra cluster-keys` sets the cluster's.
    tls = {
      source  = "hashicorp/tls"
      version = ">= 4.0.0, < 5.0.0"
    }
  }

  backend "oci" {}
}
