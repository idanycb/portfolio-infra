# Network exposure invariants for the network stack.
#
# Runs offline: the oci and time providers are mocked, so no credentials,
# state or cloud calls are involved. Each run applies the REAL stack and the
# REAL terraform-oci-modules-networking module against the mocks, then checks
# what is actually provisioned, module and root alike (not our locals), for
# every combination of the two feature flags.
#
# The four runs share one identical assert body. Terraform test files cannot
# share asserts across runs, so run.sh fails if the copies drift apart.
# Edit all four together.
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
  region               = "us-chicago-1"
  oci_profile          = "MOCK"
  tenancy_ocid         = "ocid1.tenancy.oc1..mock"
  bastion_client_cidrs = ["203.0.113.10/32"]
}

run "defaults" {
  command = apply

  variables {
    enable_data_subnet = false
    enable_bastion     = false
  }

  assert {
    condition = alltrue([
      for r in concat(
        values(module.network.provisioned_networking_resources.network_security_groups_ingress_rules),
        values(oci_core_network_security_group_security_rule.bastion),
      ) :
      r.source_type == "NETWORK_SECURITY_GROUP" ? contains([for n in values(module.network.provisioned_network_security_group_ids) : n.id], r.source) :
      r.source_type != "CIDR_BLOCK" ? false :
      (r.protocol == "1" && length(r.icmp_options) == 1 && r.icmp_options[0].type == 3 && r.icmp_options[0].code == 4) ||
      (r.network_security_group_id == module.network.provisioned_network_security_group_ids["edge"].id && r.source == "::/0" && r.protocol == "17" &&
        length(r.udp_options) == 1 && length(r.udp_options[0].destination_port_range) == 1 &&
      r.udp_options[0].destination_port_range[0].min == 41641 && r.udp_options[0].destination_port_range[0].max == 41641) ||
      (length(oci_bastion_bastion.this) == 1 && r.source == "${oci_bastion_bastion.this[0].private_endpoint_ip_address}/32" && r.protocol == "6" &&
      contains([22, 6443], r.tcp_options[0].destination_port_range[0].min) && r.tcp_options[0].destination_port_range[0].min == r.tcp_options[0].destination_port_range[0].max)
    ])
    error_message = "EXPOSURE: an NSG ingress rule admits a source other than this VCN's own NSGs, path-MTU ICMP (type 3 code 4), Tailscale from ::/0 on UDP 41641 to the edge NSG only, or the Bastion endpoint /32 on TCP 22/6443."
  }

  assert {
    condition = alltrue(concat(
      [
        for sl in concat(
          values(module.network.provisioned_networking_resources.security_lists),
          values(module.network.provisioned_networking_resources.default_security_lists),
        ) : length(coalesce(sl.ingress_security_rules, [])) == 0
      ],
      [
        for id in oci_core_subnet.edge.security_list_ids : contains([
          for sl in concat(
            values(module.network.provisioned_networking_resources.security_lists),
            values(module.network.provisioned_networking_resources.default_security_lists),
          ) : sl.id
        ], id)
      ],
    ))
    error_message = "EXPOSURE: a security list (or the VCN default security list) has ingress rules, or the edge subnet uses a security list that was not checked; ingress must live only in NSGs."
  }

  assert {
    condition = alltrue([
      for s in values(module.network.provisioned_networking_resources.subnets) :
      s.prohibit_internet_ingress && s.prohibit_public_ip_on_vnic
    ])
    error_message = "EXPOSURE: a subnet other than edge allows public IPs or internet ingress."
  }

  assert {
    condition = alltrue([
      for e in concat(
        [for a in values(module.network.provisioned_networking_resources.route_tables_attachments) : { route_table_id = a.route_table_id, ipv6_only = false }],
        [{ route_table_id = oci_core_subnet.edge.route_table_id, ipv6_only = true }],
        ) : length([
          for rt in merge(values(module.network.provisioned_networking_resources.route_tables)...) : rt
          if rt.id == e.route_table_id && anytrue([
            for rr in coalesce(rt.route_rules, []) :
            rr.network_entity_id == module.network.provisioned_internet_gateway_ids["IGW"].id && !(e.ipv6_only && rr.destination == "::/0")
          ])
      ]) == 0
    ])
    error_message = "EXPOSURE: a subnet other than edge routes through the Internet Gateway, or edge routes anything but ::/0 through it."
  }

  assert {
    condition = !contains(keys(module.network.provisioned_networking_resources.subnets), "data") || alltrue([
      for rt in merge(values(module.network.provisioned_networking_resources.route_tables)...) :
      length(coalesce(rt.route_rules, [])) == 0
      if rt.id == module.network.provisioned_networking_resources.route_tables_attachments["data"].route_table_id
    ])
    error_message = "EXPOSURE: the data subnet's route table has routes; it must stay isolated."
  }
}

run "bastion_only" {
  command = apply

  variables {
    enable_data_subnet = false
    enable_bastion     = true
  }

  assert {
    condition = alltrue([
      for r in concat(
        values(module.network.provisioned_networking_resources.network_security_groups_ingress_rules),
        values(oci_core_network_security_group_security_rule.bastion),
      ) :
      r.source_type == "NETWORK_SECURITY_GROUP" ? contains([for n in values(module.network.provisioned_network_security_group_ids) : n.id], r.source) :
      r.source_type != "CIDR_BLOCK" ? false :
      (r.protocol == "1" && length(r.icmp_options) == 1 && r.icmp_options[0].type == 3 && r.icmp_options[0].code == 4) ||
      (r.network_security_group_id == module.network.provisioned_network_security_group_ids["edge"].id && r.source == "::/0" && r.protocol == "17" &&
        length(r.udp_options) == 1 && length(r.udp_options[0].destination_port_range) == 1 &&
      r.udp_options[0].destination_port_range[0].min == 41641 && r.udp_options[0].destination_port_range[0].max == 41641) ||
      (length(oci_bastion_bastion.this) == 1 && r.source == "${oci_bastion_bastion.this[0].private_endpoint_ip_address}/32" && r.protocol == "6" &&
      contains([22, 6443], r.tcp_options[0].destination_port_range[0].min) && r.tcp_options[0].destination_port_range[0].min == r.tcp_options[0].destination_port_range[0].max)
    ])
    error_message = "EXPOSURE: an NSG ingress rule admits a source other than this VCN's own NSGs, path-MTU ICMP (type 3 code 4), Tailscale from ::/0 on UDP 41641 to the edge NSG only, or the Bastion endpoint /32 on TCP 22/6443."
  }

  assert {
    condition = alltrue(concat(
      [
        for sl in concat(
          values(module.network.provisioned_networking_resources.security_lists),
          values(module.network.provisioned_networking_resources.default_security_lists),
        ) : length(coalesce(sl.ingress_security_rules, [])) == 0
      ],
      [
        for id in oci_core_subnet.edge.security_list_ids : contains([
          for sl in concat(
            values(module.network.provisioned_networking_resources.security_lists),
            values(module.network.provisioned_networking_resources.default_security_lists),
          ) : sl.id
        ], id)
      ],
    ))
    error_message = "EXPOSURE: a security list (or the VCN default security list) has ingress rules, or the edge subnet uses a security list that was not checked; ingress must live only in NSGs."
  }

  assert {
    condition = alltrue([
      for s in values(module.network.provisioned_networking_resources.subnets) :
      s.prohibit_internet_ingress && s.prohibit_public_ip_on_vnic
    ])
    error_message = "EXPOSURE: a subnet other than edge allows public IPs or internet ingress."
  }

  assert {
    condition = alltrue([
      for e in concat(
        [for a in values(module.network.provisioned_networking_resources.route_tables_attachments) : { route_table_id = a.route_table_id, ipv6_only = false }],
        [{ route_table_id = oci_core_subnet.edge.route_table_id, ipv6_only = true }],
        ) : length([
          for rt in merge(values(module.network.provisioned_networking_resources.route_tables)...) : rt
          if rt.id == e.route_table_id && anytrue([
            for rr in coalesce(rt.route_rules, []) :
            rr.network_entity_id == module.network.provisioned_internet_gateway_ids["IGW"].id && !(e.ipv6_only && rr.destination == "::/0")
          ])
      ]) == 0
    ])
    error_message = "EXPOSURE: a subnet other than edge routes through the Internet Gateway, or edge routes anything but ::/0 through it."
  }

  assert {
    condition = !contains(keys(module.network.provisioned_networking_resources.subnets), "data") || alltrue([
      for rt in merge(values(module.network.provisioned_networking_resources.route_tables)...) :
      length(coalesce(rt.route_rules, [])) == 0
      if rt.id == module.network.provisioned_networking_resources.route_tables_attachments["data"].route_table_id
    ])
    error_message = "EXPOSURE: the data subnet's route table has routes; it must stay isolated."
  }
}

run "data_only" {
  command = apply

  variables {
    enable_data_subnet = true
    enable_bastion     = false
  }

  assert {
    condition = alltrue([
      for r in concat(
        values(module.network.provisioned_networking_resources.network_security_groups_ingress_rules),
        values(oci_core_network_security_group_security_rule.bastion),
      ) :
      r.source_type == "NETWORK_SECURITY_GROUP" ? contains([for n in values(module.network.provisioned_network_security_group_ids) : n.id], r.source) :
      r.source_type != "CIDR_BLOCK" ? false :
      (r.protocol == "1" && length(r.icmp_options) == 1 && r.icmp_options[0].type == 3 && r.icmp_options[0].code == 4) ||
      (r.network_security_group_id == module.network.provisioned_network_security_group_ids["edge"].id && r.source == "::/0" && r.protocol == "17" &&
        length(r.udp_options) == 1 && length(r.udp_options[0].destination_port_range) == 1 &&
      r.udp_options[0].destination_port_range[0].min == 41641 && r.udp_options[0].destination_port_range[0].max == 41641) ||
      (length(oci_bastion_bastion.this) == 1 && r.source == "${oci_bastion_bastion.this[0].private_endpoint_ip_address}/32" && r.protocol == "6" &&
      contains([22, 6443], r.tcp_options[0].destination_port_range[0].min) && r.tcp_options[0].destination_port_range[0].min == r.tcp_options[0].destination_port_range[0].max)
    ])
    error_message = "EXPOSURE: an NSG ingress rule admits a source other than this VCN's own NSGs, path-MTU ICMP (type 3 code 4), Tailscale from ::/0 on UDP 41641 to the edge NSG only, or the Bastion endpoint /32 on TCP 22/6443."
  }

  assert {
    condition = alltrue(concat(
      [
        for sl in concat(
          values(module.network.provisioned_networking_resources.security_lists),
          values(module.network.provisioned_networking_resources.default_security_lists),
        ) : length(coalesce(sl.ingress_security_rules, [])) == 0
      ],
      [
        for id in oci_core_subnet.edge.security_list_ids : contains([
          for sl in concat(
            values(module.network.provisioned_networking_resources.security_lists),
            values(module.network.provisioned_networking_resources.default_security_lists),
          ) : sl.id
        ], id)
      ],
    ))
    error_message = "EXPOSURE: a security list (or the VCN default security list) has ingress rules, or the edge subnet uses a security list that was not checked; ingress must live only in NSGs."
  }

  assert {
    condition = alltrue([
      for s in values(module.network.provisioned_networking_resources.subnets) :
      s.prohibit_internet_ingress && s.prohibit_public_ip_on_vnic
    ])
    error_message = "EXPOSURE: a subnet other than edge allows public IPs or internet ingress."
  }

  assert {
    condition = alltrue([
      for e in concat(
        [for a in values(module.network.provisioned_networking_resources.route_tables_attachments) : { route_table_id = a.route_table_id, ipv6_only = false }],
        [{ route_table_id = oci_core_subnet.edge.route_table_id, ipv6_only = true }],
        ) : length([
          for rt in merge(values(module.network.provisioned_networking_resources.route_tables)...) : rt
          if rt.id == e.route_table_id && anytrue([
            for rr in coalesce(rt.route_rules, []) :
            rr.network_entity_id == module.network.provisioned_internet_gateway_ids["IGW"].id && !(e.ipv6_only && rr.destination == "::/0")
          ])
      ]) == 0
    ])
    error_message = "EXPOSURE: a subnet other than edge routes through the Internet Gateway, or edge routes anything but ::/0 through it."
  }

  assert {
    condition = !contains(keys(module.network.provisioned_networking_resources.subnets), "data") || alltrue([
      for rt in merge(values(module.network.provisioned_networking_resources.route_tables)...) :
      length(coalesce(rt.route_rules, [])) == 0
      if rt.id == module.network.provisioned_networking_resources.route_tables_attachments["data"].route_table_id
    ])
    error_message = "EXPOSURE: the data subnet's route table has routes; it must stay isolated."
  }
}

run "bastion_and_data" {
  command = apply

  variables {
    enable_data_subnet = true
    enable_bastion     = true
  }

  assert {
    condition = alltrue([
      for r in concat(
        values(module.network.provisioned_networking_resources.network_security_groups_ingress_rules),
        values(oci_core_network_security_group_security_rule.bastion),
      ) :
      r.source_type == "NETWORK_SECURITY_GROUP" ? contains([for n in values(module.network.provisioned_network_security_group_ids) : n.id], r.source) :
      r.source_type != "CIDR_BLOCK" ? false :
      (r.protocol == "1" && length(r.icmp_options) == 1 && r.icmp_options[0].type == 3 && r.icmp_options[0].code == 4) ||
      (r.network_security_group_id == module.network.provisioned_network_security_group_ids["edge"].id && r.source == "::/0" && r.protocol == "17" &&
        length(r.udp_options) == 1 && length(r.udp_options[0].destination_port_range) == 1 &&
      r.udp_options[0].destination_port_range[0].min == 41641 && r.udp_options[0].destination_port_range[0].max == 41641) ||
      (length(oci_bastion_bastion.this) == 1 && r.source == "${oci_bastion_bastion.this[0].private_endpoint_ip_address}/32" && r.protocol == "6" &&
      contains([22, 6443], r.tcp_options[0].destination_port_range[0].min) && r.tcp_options[0].destination_port_range[0].min == r.tcp_options[0].destination_port_range[0].max)
    ])
    error_message = "EXPOSURE: an NSG ingress rule admits a source other than this VCN's own NSGs, path-MTU ICMP (type 3 code 4), Tailscale from ::/0 on UDP 41641 to the edge NSG only, or the Bastion endpoint /32 on TCP 22/6443."
  }

  assert {
    condition = alltrue(concat(
      [
        for sl in concat(
          values(module.network.provisioned_networking_resources.security_lists),
          values(module.network.provisioned_networking_resources.default_security_lists),
        ) : length(coalesce(sl.ingress_security_rules, [])) == 0
      ],
      [
        for id in oci_core_subnet.edge.security_list_ids : contains([
          for sl in concat(
            values(module.network.provisioned_networking_resources.security_lists),
            values(module.network.provisioned_networking_resources.default_security_lists),
          ) : sl.id
        ], id)
      ],
    ))
    error_message = "EXPOSURE: a security list (or the VCN default security list) has ingress rules, or the edge subnet uses a security list that was not checked; ingress must live only in NSGs."
  }

  assert {
    condition = alltrue([
      for s in values(module.network.provisioned_networking_resources.subnets) :
      s.prohibit_internet_ingress && s.prohibit_public_ip_on_vnic
    ])
    error_message = "EXPOSURE: a subnet other than edge allows public IPs or internet ingress."
  }

  assert {
    condition = alltrue([
      for e in concat(
        [for a in values(module.network.provisioned_networking_resources.route_tables_attachments) : { route_table_id = a.route_table_id, ipv6_only = false }],
        [{ route_table_id = oci_core_subnet.edge.route_table_id, ipv6_only = true }],
        ) : length([
          for rt in merge(values(module.network.provisioned_networking_resources.route_tables)...) : rt
          if rt.id == e.route_table_id && anytrue([
            for rr in coalesce(rt.route_rules, []) :
            rr.network_entity_id == module.network.provisioned_internet_gateway_ids["IGW"].id && !(e.ipv6_only && rr.destination == "::/0")
          ])
      ]) == 0
    ])
    error_message = "EXPOSURE: a subnet other than edge routes through the Internet Gateway, or edge routes anything but ::/0 through it."
  }

  assert {
    condition = !contains(keys(module.network.provisioned_networking_resources.subnets), "data") || alltrue([
      for rt in merge(values(module.network.provisioned_networking_resources.route_tables)...) :
      length(coalesce(rt.route_rules, [])) == 0
      if rt.id == module.network.provisioned_networking_resources.route_tables_attachments["data"].route_table_id
    ])
    error_message = "EXPOSURE: the data subnet's route table has routes; it must stay isolated."
  }
}
