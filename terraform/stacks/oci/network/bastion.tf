resource "oci_bastion_bastion" "this" {
  count = var.enable_bastion ? 1 : 0

  bastion_type                 = "STANDARD"
  compartment_id               = local.network_compartment_id
  name                         = "${local.prefix}bastion"
  target_subnet_id             = module.network.provisioned_subnet_ids["management"].id
  client_cidr_block_allow_list = var.bastion_client_cidrs
  max_session_ttl_in_seconds   = 3600
  freeform_tags                = local.tags

  # Bastion requires the service gateway route, which the module attaches after subnet creation.
  depends_on = [module.network]
}

locals {
  bastion_rules = var.enable_bastion ? {
    api = { nsg = "control_plane", port = 6443, description = "Bastion port forwarding to the Kubernetes API." }
    ssh = { nsg = "management", port = 22, description = "Bastion sessions to SSH on administrative VMs." }
  } : {}
}

resource "oci_core_network_security_group_security_rule" "bastion" {
  for_each = local.bastion_rules

  network_security_group_id = module.network.provisioned_network_security_group_ids[each.value.nsg].id
  direction                 = "INGRESS"
  protocol                  = "6"
  source                    = "${oci_bastion_bastion.this[0].private_endpoint_ip_address}/32"
  source_type               = "CIDR_BLOCK"
  stateless                 = false
  description               = each.value.description

  tcp_options {
    destination_port_range {
      min = each.value.port
      max = each.value.port
    }
  }
}
