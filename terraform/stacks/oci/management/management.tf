locals {
  hostname = "portfolio-router"
  shape    = "VM.Standard.E2.1.Micro"

  network        = data.terraform_remote_state.network.outputs
  compartment_id = local.network.compartment_ids.app
  subnet_cidrs   = local.network.subnet_cidrs

  tags = {
    "project"     = "portfolio"
    "environment" = "prod"
    "managed-by"  = "terraform"
    "stack"       = "management"
  }

  user_data = templatefile("${path.module}/cloud-init.yaml.tftpl", {
    auth_key         = tailscale_tailnet_key.router.key
    hostname         = local.hostname
    advertise_routes = join(",", local.routes)
    tag              = local.router_tag
  })
}

# OCI applies user_data only on first boot and updates it in place, so a change would
# silently do nothing. Hashing it into a trigger turns every change into a replacement.
resource "terraform_data" "user_data" {
  input = sha256(local.user_data)
}

resource "oci_core_instance" "router" {
  compartment_id      = local.compartment_id
  availability_domain = data.oci_identity_availability_domains.this.availability_domains[var.availability_domain_number - 1].name
  display_name        = local.hostname
  shape               = local.shape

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

  lifecycle {
    replace_triggered_by = [terraform_data.user_data]
    ignore_changes       = [source_details[0].source_id]
  }
}
