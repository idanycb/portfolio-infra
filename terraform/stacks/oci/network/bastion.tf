resource "oci_bastion_bastion" "this" {
  bastion_type                 = "STANDARD"
  compartment_id               = local.compartment_ids.network
  name                         = "${local.prefix}bastion"
  target_subnet_id             = module.network.provisioned_subnet_ids["management"].id
  max_session_ttl_in_seconds   = 10800
  client_cidr_block_allow_list = ["192.0.2.1/32"]
  freeform_tags                = local.tags

  # Bastion requires the service gateway route, which the module attaches after subnet creation.
  depends_on = [module.network]

  # OCI rejects an empty allowlist, so the Bastion starts with TEST-NET-1 (RFC 5737), an address no
  # client can come from. Terraform never changes it afterwards: `infra tunnel` replaces it with the
  # laptop's current public IPv4 /32 before each session.
  lifecycle {
    ignore_changes = [client_cidr_block_allow_list]
  }
}

resource "oci_core_network_security_group_security_rule" "bastion_api" {
  network_security_group_id = module.network.provisioned_network_security_group_ids["control_plane"].id
  direction                 = "INGRESS"
  protocol                  = "6"
  source                    = "${oci_bastion_bastion.this.private_endpoint_ip_address}/32"
  source_type               = "CIDR_BLOCK"
  stateless                 = false
  description               = "Bastion port forwarding to the Kubernetes API."

  tcp_options {
    destination_port_range {
      min = 6443
      max = 6443
    }
  }
}

# Bastion used to be optional (count) with a rule per target. Keep an existing one instead of replacing it.
moved {
  from = oci_bastion_bastion.this[0]
  to   = oci_bastion_bastion.this
}

moved {
  from = oci_core_network_security_group_security_rule.bastion["api"]
  to   = oci_core_network_security_group_security_rule.bastion_api
}
