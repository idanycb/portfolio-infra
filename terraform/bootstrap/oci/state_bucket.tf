data "oci_objectstorage_namespace" "this" {
  compartment_id = var.tenancy_ocid
}

# Holds the tunnel secret, the tunnel token and the router's spent auth key. CI must never read it.
resource "oci_objectstorage_bucket" "local_state" {
  compartment_id = local.compartment_ids[local.compartment_keys.terraform]
  namespace      = data.oci_objectstorage_namespace.this.namespace
  name           = var.local_state_bucket_name

  access_type           = "NoPublicAccess"
  storage_tier          = "Standard"
  versioning            = "Enabled"
  object_events_enabled = false
  freeform_tags         = var.freeform_tags

  lifecycle {
    prevent_destroy = true
  }
}

resource "oci_objectstorage_bucket" "state" {
  compartment_id = local.compartment_ids[local.compartment_keys.terraform]
  namespace      = data.oci_objectstorage_namespace.this.namespace
  name           = var.state_bucket_name

  access_type           = "NoPublicAccess"
  storage_tier          = "Standard"
  versioning            = "Enabled"
  object_events_enabled = false
  freeform_tags         = var.freeform_tags

  lifecycle {
    prevent_destroy = true
  }
}
