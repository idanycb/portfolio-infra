variable "region" {
  description = "OCI region for the network."
  type        = string
}

variable "oci_profile" {
  description = "OCI CLI config profile holding the session token."
  type        = string
}

variable "tenancy_ocid" {
  description = "Tenancy OCID, used to find the bootstrap compartments by name."
  type        = string

  validation {
    condition     = can(regex("^ocid1\\.tenancy\\.", var.tenancy_ocid))
    error_message = "tenancy_ocid must be a tenancy OCID."
  }
}

variable "enable_data_subnet" {
  description = "Create the reserved data subnet with its isolated route table and NSG."
  type        = bool
  default     = false
}
