locals {
  router   = jsondecode(file("${path.module}/router.json"))
  hostname = local.router.hostname
  # E2.1.Micro is not offered in us-chicago-1. The cheapest shape that is: one E4 OCPU,
  # burstable at a 12.5% baseline (billed at the baseline), with the 1 GB minimum.
  shape = "VM.Standard.E4.Flex"

  network        = data.terraform_remote_state.network.outputs
  compartment_id = local.network.compartment_ids.app
  subnet_cidrs   = local.network.subnet_cidrs

  tags = {
    "project"     = "portfolio"
    "environment" = "prod"
    "managed-by"  = "terraform"
    "stack"       = "management"
  }

  cloud_init = {
    hostname         = local.hostname
    advertise_routes = join(",", local.routes)
    tag              = local.router_tag
  }
  user_data = templatefile("${path.module}/cloud-init.yaml.tftpl", merge(local.cloud_init, { auth_key = var.tailscale_auth_key }))
}

# OCI applies user_data only on first boot and updates it in place, so a change would
# silently do nothing. Hashing it into a trigger turns every change into a replacement.
# The hash leaves out the auth key: every plan brings a fresh one, and only a VM being
# created needs it.
resource "terraform_data" "user_data" {
  input = sha256(templatefile("${path.module}/cloud-init.yaml.tftpl", merge(local.cloud_init, { auth_key = "" })))
}

resource "oci_core_instance" "router" {
  compartment_id      = local.compartment_id
  availability_domain = data.oci_identity_availability_domains.this.availability_domains[var.availability_domain_number - 1].name
  display_name        = local.hostname
  shape               = local.shape

  shape_config {
    ocpus                     = 1
    memory_in_gbs             = 1
    baseline_ocpu_utilization = "BASELINE_1_8"
  }

  create_vnic_details {
    subnet_id              = local.network.subnet_ids.edge
    nsg_ids                = [local.network.nsg_ids.edge]
    hostname_label         = local.hostname
    assign_public_ip       = false
    assign_ipv6ip          = true
    skip_source_dest_check = true
  }

  source_details {
    source_type             = "image"
    source_id               = data.oci_core_images.ubuntu.images[0].id
    boot_volume_size_in_gbs = 50
  }

  instance_options {
    are_legacy_imds_endpoints_disabled = true
  }

  metadata = {
    user_data = base64encode(local.user_data)
  }

  freeform_tags = local.tags

  # The policy must own the router tag and auto-approve its routes before it boots.
  depends_on = [tailscale_acl.this]

  lifecycle {
    replace_triggered_by = [terraform_data.user_data]
    ignore_changes       = [metadata, source_details[0].source_id]
  }
}
