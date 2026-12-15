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
  value       = { for key, subnet in module.network.provisioned_subnet_ids : key => subnet.id }
}

output "subnet_cidrs" {
  description = "Subnet CIDRs by role."
  value       = local.subnet_cidrs
}

output "nsg_ids" {
  description = "NSG OCIDs by role: edge, control_plane, workers, pods, management and optional data."
  value       = { for key, nsg in module.network.provisioned_network_security_group_ids : key => nsg.id }
}

output "route_table_ids" {
  description = "Route table OCIDs: public, private, control_plane and optional isolated."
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
