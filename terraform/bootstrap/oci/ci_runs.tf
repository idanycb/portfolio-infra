# Full logs stay here because the Actions logs are public.
resource "oci_objectstorage_bucket" "ci_runs" {
  compartment_id = local.compartment_ids[local.compartment_keys.terraform]
  namespace      = data.oci_objectstorage_namespace.this.namespace
  name           = var.ci_runs_bucket_name

  access_type           = "NoPublicAccess"
  storage_tier          = "Standard"
  versioning            = "Disabled" # expired logs should really be gone
  object_events_enabled = false
  freeform_tags         = var.freeform_tags
}

resource "oci_objectstorage_object_lifecycle_policy" "ci_runs" {
  namespace = data.oci_objectstorage_namespace.this.namespace
  bucket    = oci_objectstorage_bucket.ci_runs.name

  rules {
    name        = "delete-after-${var.ci_runs_retention_days}-days"
    action      = "DELETE"
    target      = "objects"
    time_amount = var.ci_runs_retention_days
    time_unit   = "DAYS"
    is_enabled  = true
  }

  # OCI requires delete permission before accepting a lifecycle rule.
  depends_on = [module.policies]
}
