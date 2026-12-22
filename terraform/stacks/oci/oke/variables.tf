variable "region" {
  description = "OCI region of the cluster."
  type        = string
}

variable "oci_profile" {
  description = "OCI CLI config profile holding the session token."
  type        = string
}

variable "tenancy_ocid" {
  description = "Tenancy OCID, used to list the region's availability domains."
  type        = string

  validation {
    condition     = can(regex("^ocid1\\.tenancy\\.", var.tenancy_ocid))
    error_message = "tenancy_ocid must be a tenancy OCID."
  }
}

variable "kubernetes_version" {
  description = "Kubernetes version of the control plane and the node pool. OKE Basic never upgrades itself, so this is pinned and checked against what OKE currently offers. Renovate and infra k8s-validate read the default."
  type        = string
  default     = "v1.37.1"

  validation {
    condition     = can(regex("^v[0-9]+\\.[0-9]+\\.[0-9]+$", var.kubernetes_version))
    error_message = "kubernetes_version must look like v1.35.2."
  }
}
