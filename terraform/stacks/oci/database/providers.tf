provider "oci" {
  region              = var.region
  config_file_profile = var.oci_profile
  auth                = "SecurityToken"
  ignore_defined_tags = ["Oracle-Tags.CreatedBy", "Oracle-Tags.CreatedOn"]
}
