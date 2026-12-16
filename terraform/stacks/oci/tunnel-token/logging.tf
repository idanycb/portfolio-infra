# Invoke logs for both function applications: what each function writes to stdout and stderr,
# including a container that fails to start. 30 days is the shortest retention OCI allows and
# the volume stays far below the free 10 GB a month.
resource "oci_logging_log_group" "functions" {
  compartment_id = local.tunnel_compartment_id
  display_name   = "tunnel-functions"
  description    = "Invoke logs of the tunnel-rotate and tunnel-delivery function applications."
  freeform_tags  = local.tags
}

resource "oci_logging_log" "invoke" {
  for_each = {
    rotate   = oci_functions_application.rotate.id
    delivery = oci_functions_application.delivery.id
  }

  log_group_id       = oci_logging_log_group.functions.id
  display_name       = "${each.key}-invoke"
  log_type           = "SERVICE"
  is_enabled         = true
  retention_duration = 30
  freeform_tags      = local.tags

  configuration {
    source {
      category    = "invoke"
      resource    = each.value
      service     = "functions"
      source_type = "OCISERVICE"
    }
  }
}
