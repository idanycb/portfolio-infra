variable "region" {
  description = "OCI region of the database. Always Free databases exist only in the tenancy's home region."
  type        = string
}

variable "oci_profile" {
  description = "OCI CLI config profile holding the session token."
  type        = string
}
