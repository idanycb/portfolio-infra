output "compartment_ids" {
  description = "Compartment OCIDs: network (portfolio/network) and app (portfolio/app)."
  value       = local.compartment_ids
}

output "vcn_id" {
  description = "OCID of portfolio-vcn. OKE: vcn_id with create_vcn = false."
  value       = module.network.provisioned_vcn_ids[local.prefix].id
}

output "vcn_cidr" {
  description = "IPv4 CIDR of portfolio-vcn."
  value       = local.vcn_cidr
}

output "subnet_ids" {
  description = "Subnet OCIDs by role: edge, control_plane, workers, pods, management and optional data."
  value = merge(
    { for key, subnet in module.network.provisioned_subnet_ids : key => subnet.id },
    { edge = oci_core_subnet.edge.id },
  )
}

output "subnet_cidrs" {
  description = "Subnet IPv4 CIDRs by role."
  value       = local.subnet_cidrs
}

output "edge_ipv6_cidr" {
  description = "IPv6 /64 of the edge subnet, carved from the VCN's OCI-allocated /56."
  value       = one(oci_core_subnet.edge.ipv6cidr_blocks)
}

output "nsg_ids" {
  description = "NSG OCIDs by role: edge, control_plane, workers, pods, management and optional data."
  value       = { for key, nsg in module.network.provisioned_network_security_group_ids : key => nsg.id }
}

output "route_table_ids" {
  description = "Route table OCIDs: edge, private, control_plane and optional isolated."
  value       = { for key in keys(local.route_tables) : key => module.network.provisioned_route_table_ids[key].id }
}

output "internet_gateway_id" {
  description = "OCID of the Internet Gateway."
  value       = module.network.provisioned_internet_gateway_ids["IGW"].id
}

output "nat_gateway_id" {
  description = "OCID of the NAT Gateway."
  value       = module.network.provisioned_nat_gateway_ids["NATGW"].id
}

output "nat_gateway_public_ip" {
  description = "Public IPv4 of the NAT Gateway, the cluster's only way out. Infisical trusted IP."
  value       = module.network.provisioned_networking_resources.nat_gateways["NATGW"].nat_ip
}

output "service_gateway_id" {
  description = "OCID of the Service Gateway for all regional OCI services."
  value       = module.network.provisioned_service_gateway_ids["SGW"].id
}

output "bastion_id" {
  description = "OCID of the managed Bastion, or null when disabled."
  value       = one(oci_bastion_bastion.this[*].id)
}

output "kubernetes_service_cidr" {
  description = "ClusterIP range reserved for the OKE cluster in this VCN. OKE: services_cidr."
  value       = local.kubernetes_service_cidr
}
