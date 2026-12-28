locals {
  tags = {
    "project"     = "portfolio"
    "environment" = "prod"
    "managed-by"  = "terraform"
    "stack"       = "database"
  }

  network = data.terraform_remote_state.network.outputs

  allowed_networks = ["${local.network.vcn_id};${local.network.subnet_cidrs.pods}"]
}

data "terraform_remote_state" "network" {
  backend = "oci"
  config = {
    bucket              = "tf-state"
    namespace           = data.oci_objectstorage_namespace.this.namespace
    key                 = "network/oci/terraform.tfstate"
    region              = var.region
    config_file_profile = var.oci_profile
    auth                = "SecurityToken"
  }
}

data "oci_objectstorage_namespace" "this" {
  compartment_id = var.tenancy_ocid
}

resource "random_password" "initial_admin" {
  length      = 30
  special     = false
  min_upper   = 1
  min_lower   = 1
  min_numeric = 1
}

resource "oci_database_autonomous_database" "this" {
  compartment_id = local.network.compartment_ids.app
  db_name        = "findoc"
  display_name   = "findoc"
  db_workload    = "OLTP"
  db_version     = "26ai"
  license_model  = "LICENSE_INCLUDED"

  is_free_tier             = true
  cpu_core_count           = 1
  data_storage_size_in_tbs = 1
  is_auto_scaling_enabled  = false

  admin_password = random_password.initial_admin.result

  whitelisted_ips             = local.allowed_networks
  is_mtls_connection_required = false

  freeform_tags = local.tags

  lifecycle {
    prevent_destroy = true

    ignore_changes = [admin_password, cpu_core_count, data_storage_size_in_tbs]
  }
}
