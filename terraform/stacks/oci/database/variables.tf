variable "region" {
  description = "OCI region of the database. Always Free databases exist only in the tenancy's home region."
  type        = string
}

variable "oci_profile" {
  description = "OCI CLI config profile holding the session token."
  type        = string
}

variable "tenancy_ocid" {
  description = "Tenancy OCID. The CLI sets it for every stack."
  type        = string

  validation {
    condition     = can(regex("^ocid1\\.tenancy\\.", var.tenancy_ocid))
    error_message = "tenancy_ocid must be a tenancy OCID."
  }
}
