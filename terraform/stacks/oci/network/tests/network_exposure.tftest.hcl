# Network exposure invariants for the network stack.
#
# Runs offline: the oci and time providers are mocked, so no credentials,
# state or cloud calls are involved. Each run applies the REAL stack and the
# REAL terraform-oci-modules-networking module against the mocks, then checks
# what is actually provisioned, module and root alike (not our locals), for
# both values of the one feature flag (enable_data_subnet).
#
# The two runs share one identical assert body. Terraform test files cannot
# share asserts across runs, so run.sh fails if the copies drift apart.
# Edit both together.
#
# Run:  .claude/skills/verify-network-exposure/run.sh
# Docs: .claude/skills/verify-network-exposure/SKILL.md

mock_provider "oci" {
  override_data {
    target = data.oci_identity_compartments.accessible
    values = {
      compartments = [
        { id = "ocid1.compartment.oc1..portfolio", name = "portfolio", compartment_id = "ocid1.tenancy.oc1..mock" },
        { id = "ocid1.compartment.oc1..network", name = "network", compartment_id = "ocid1.compartment.oc1..portfolio" },
        { id = "ocid1.compartment.oc1..app", name = "app", compartment_id = "ocid1.compartment.oc1..portfolio" },
      ]
    }
  }

  override_data {
    target = module.network.data.oci_core_services.oci_services
    values = {
      services = [
        { id = "ocid1.service.oc1..all", name = "All ORD Services In Oracle Services Network", cidr_block = "all-ord-services-in-oracle-services-network", description = "mock" },
        { id = "ocid1.service.oc1..os", name = "OCI ORD Object Storage", cidr_block = "oci-ord-objectstorage", description = "mock" },
      ]
    }
  }

  override_resource {
    target = module.network.oci_core_vcn.these
    values = { ipv6cidr_blocks = ["2001:db8:0:100::/56"] }
  }

  override_resource {
    target = oci_bastion_bastion.this
    values = { private_endpoint_ip_address = "10.10.9.77" }
  }
}

mock_provider "time" {}

variables {
  region       = "us-chicago-1"
  oci_profile  = "MOCK"
  tenancy_ocid = "ocid1.tenancy.oc1..mock"
}

run "defaults" {
  command = apply

  variables {
    enable_data_subnet = false
  }

  assert {
    condition = alltrue([
      for r in concat(
        values(module.network.provisioned_networking_resources.network_security_groups_ingress_rules),
        [oci_core_network_security_group_security_rule.bastion_api],
      ) :
      r.source_type == "NETWORK_SECURITY_GROUP" ? contains([for n in values(module.network.provisioned_network_security_group_ids) : n.id], r.source) :
      r.source_type != "CIDR_BLOCK" ? false :
      (r.protocol == "1" && length(r.icmp_options) == 1 && r.icmp_options[0].type == 3 && r.icmp_options[0].code == 4) ||
      (r.network_security_group_id == module.network.provisioned_network_security_group_ids["control_plane"].id &&
        r.source == "${oci_bastion_bastion.this.private_endpoint_ip_address}/32" && r.protocol == "6" && length(r.tcp_options) == 1 &&
        length(r.tcp_options[0].destination_port_range) == 1 &&
      r.tcp_options[0].destination_port_range[0].min == 6443 && r.tcp_options[0].destination_port_range[0].max == 6443)
    ])
    error_message = "EXPOSURE: an NSG ingress rule admits a source other than this VCN's own NSGs, path-MTU ICMP (type 3 code 4), or the Bastion endpoint /32 on TCP 6443 to the control-plane NSG."
  }

  assert {
    condition = alltrue([
      for sl in concat(
        values(module.network.provisioned_networking_resources.security_lists),
        values(module.network.provisioned_networking_resources.default_security_lists),
      ) : length(coalesce(sl.ingress_security_rules, [])) == 0
    ])
    error_message = "EXPOSURE: a security list (or the VCN default security list) has ingress rules; ingress must live only in NSGs."
  }

  assert {
    condition = alltrue([
      for s in values(module.network.provisioned_networking_resources.subnets) :
      s.prohibit_internet_ingress && s.prohibit_public_ip_on_vnic
    ])
    error_message = "EXPOSURE: a subnet allows public IPs or internet ingress."
  }

  assert {
    condition     = length(module.network.provisioned_internet_gateway_ids) == 0
    error_message = "EXPOSURE: the VCN has an Internet Gateway; nothing in it may be reachable from the internet."
  }

  assert {
    condition = !contains(keys(module.network.provisioned_networking_resources.subnets), "data") || alltrue([
      for rt in merge(values(module.network.provisioned_networking_resources.route_tables)...) :
      length(coalesce(rt.route_rules, [])) == 0
      if rt.id == module.network.provisioned_networking_resources.route_tables_attachments["data"].route_table_id
    ])
    error_message = "EXPOSURE: the data subnet's route table has routes; it must stay isolated."
  }

  assert {
    condition = contains(keys(module.network.provisioned_networking_resources.subnets), "functions") && alltrue([
      for gw in [module.network.provisioned_network_security_group_ids["tunnel_gateway"].id] :
      alltrue([
        for fn in [module.network.provisioned_network_security_group_ids["tunnel_functions"].id] :
        length([for r in values(module.network.provisioned_networking_resources.network_security_groups_ingress_rules) : r if r.network_security_group_id == gw]) == 1 &&
        length([for r in values(module.network.provisioned_networking_resources.network_security_groups_ingress_rules) : r if r.network_security_group_id == fn]) == 1 &&
        alltrue([
          for r in values(module.network.provisioned_networking_resources.network_security_groups_ingress_rules) :
          r.protocol == "6" && length(r.tcp_options) == 1 && length(r.tcp_options[0].destination_port_range) == 1 &&
          r.tcp_options[0].destination_port_range[0].min == 443 && r.tcp_options[0].destination_port_range[0].max == 443 &&
          r.source_type == "NETWORK_SECURITY_GROUP" &&
          r.source == (r.network_security_group_id == gw ? module.network.provisioned_network_security_group_ids["pods"].id : gw)
          if contains([gw, fn], r.network_security_group_id)
        ])
      ])
    ])
    error_message = "EXPOSURE: the functions subnet is missing, or a tunnel token NSG admits more than TCP 443 from pods (gateway) or from the gateway NSG (functions)."
  }
}

run "data_subnet" {
  command = apply

  variables {
    enable_data_subnet = true
  }

  assert {
    condition = alltrue([
      for r in concat(
        values(module.network.provisioned_networking_resources.network_security_groups_ingress_rules),
        [oci_core_network_security_group_security_rule.bastion_api],
      ) :
      r.source_type == "NETWORK_SECURITY_GROUP" ? contains([for n in values(module.network.provisioned_network_security_group_ids) : n.id], r.source) :
      r.source_type != "CIDR_BLOCK" ? false :
      (r.protocol == "1" && length(r.icmp_options) == 1 && r.icmp_options[0].type == 3 && r.icmp_options[0].code == 4) ||
      (r.network_security_group_id == module.network.provisioned_network_security_group_ids["control_plane"].id &&
        r.source == "${oci_bastion_bastion.this.private_endpoint_ip_address}/32" && r.protocol == "6" && length(r.tcp_options) == 1 &&
        length(r.tcp_options[0].destination_port_range) == 1 &&
      r.tcp_options[0].destination_port_range[0].min == 6443 && r.tcp_options[0].destination_port_range[0].max == 6443)
    ])
    error_message = "EXPOSURE: an NSG ingress rule admits a source other than this VCN's own NSGs, path-MTU ICMP (type 3 code 4), or the Bastion endpoint /32 on TCP 6443 to the control-plane NSG."
  }

  assert {
    condition = alltrue([
      for sl in concat(
        values(module.network.provisioned_networking_resources.security_lists),
        values(module.network.provisioned_networking_resources.default_security_lists),
      ) : length(coalesce(sl.ingress_security_rules, [])) == 0
    ])
    error_message = "EXPOSURE: a security list (or the VCN default security list) has ingress rules; ingress must live only in NSGs."
  }

  assert {
    condition = alltrue([
      for s in values(module.network.provisioned_networking_resources.subnets) :
      s.prohibit_internet_ingress && s.prohibit_public_ip_on_vnic
    ])
    error_message = "EXPOSURE: a subnet allows public IPs or internet ingress."
  }

  assert {
    condition     = length(module.network.provisioned_internet_gateway_ids) == 0
    error_message = "EXPOSURE: the VCN has an Internet Gateway; nothing in it may be reachable from the internet."
  }

  assert {
    condition = !contains(keys(module.network.provisioned_networking_resources.subnets), "data") || alltrue([
      for rt in merge(values(module.network.provisioned_networking_resources.route_tables)...) :
      length(coalesce(rt.route_rules, [])) == 0
      if rt.id == module.network.provisioned_networking_resources.route_tables_attachments["data"].route_table_id
    ])
    error_message = "EXPOSURE: the data subnet's route table has routes; it must stay isolated."
  }

  assert {
    condition = contains(keys(module.network.provisioned_networking_resources.subnets), "functions") && alltrue([
      for gw in [module.network.provisioned_network_security_group_ids["tunnel_gateway"].id] :
      alltrue([
        for fn in [module.network.provisioned_network_security_group_ids["tunnel_functions"].id] :
        length([for r in values(module.network.provisioned_networking_resources.network_security_groups_ingress_rules) : r if r.network_security_group_id == gw]) == 1 &&
        length([for r in values(module.network.provisioned_networking_resources.network_security_groups_ingress_rules) : r if r.network_security_group_id == fn]) == 1 &&
        alltrue([
          for r in values(module.network.provisioned_networking_resources.network_security_groups_ingress_rules) :
          r.protocol == "6" && length(r.tcp_options) == 1 && length(r.tcp_options[0].destination_port_range) == 1 &&
          r.tcp_options[0].destination_port_range[0].min == 443 && r.tcp_options[0].destination_port_range[0].max == 443 &&
          r.source_type == "NETWORK_SECURITY_GROUP" &&
          r.source == (r.network_security_group_id == gw ? module.network.provisioned_network_security_group_ids["pods"].id : gw)
          if contains([gw, fn], r.network_security_group_id)
        ])
      ])
    ])
    error_message = "EXPOSURE: the functions subnet is missing, or a tunnel token NSG admits more than TCP 443 from pods (gateway) or from the gateway NSG (functions)."
  }
}

