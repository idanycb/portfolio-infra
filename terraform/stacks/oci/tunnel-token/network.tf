# The network stack's remote state is writable by CI, but this stack is local-only and its functions act on what
# these IDs point at: the rotation function evicts every tunnel connector that does not connect from
# CLUSTER_EGRESS_IP. So the subnet, the NSGs and the NAT Gateway IP are looked up in OCI, and must live in the
# network compartment and, for the NSGs, on the functions subnet's VCN. A forged ID fails the plan.
data "oci_core_subnet" "functions" {
  subnet_id = local.network.subnet_ids.functions

  lifecycle {
    postcondition {
      condition     = self.compartment_id == local.network_compartment_id
      error_message = "The functions subnet from the network stack's remote state is not in the ${local.network_compartment_name} compartment. The remote state is writable by CI: do not apply, and check it."
    }
  }
}

data "oci_core_network_security_group" "tunnel_gateway" {
  network_security_group_id = local.network.nsg_ids.tunnel_gateway

  lifecycle {
    postcondition {
      condition     = self.compartment_id == local.network_compartment_id && self.vcn_id == data.oci_core_subnet.functions.vcn_id
      error_message = "The tunnel_gateway NSG from the network stack's remote state is not in the ${local.network_compartment_name} compartment on the functions subnet's VCN. The remote state is writable by CI: do not apply, and check it."
    }
  }
}

data "oci_core_network_security_group" "tunnel_functions" {
  network_security_group_id = local.network.nsg_ids.tunnel_functions

  lifecycle {
    postcondition {
      condition     = self.compartment_id == local.network_compartment_id && self.vcn_id == data.oci_core_subnet.functions.vcn_id
      error_message = "The tunnel_functions NSG from the network stack's remote state is not in the ${local.network_compartment_name} compartment on the functions subnet's VCN. The remote state is writable by CI: do not apply, and check it."
    }
  }
}

# The cluster's only egress is this VCN's NAT Gateway, so its IP is the one legitimate connectors connect from.
data "oci_core_nat_gateways" "this" {
  compartment_id = local.network_compartment_id
  vcn_id         = data.oci_core_subnet.functions.vcn_id
  state          = "AVAILABLE"

  lifecycle {
    postcondition {
      condition     = length(self.nat_gateways) == 1
      error_message = "Expected exactly one available NAT Gateway in the ${local.network_compartment_name} compartment's functions VCN, found ${length(self.nat_gateways)}. CLUSTER_EGRESS_IP cannot be decided."
    }
  }
}

locals {
  nat_gateway_public_ip = one(data.oci_core_nat_gateways.this.nat_gateways).nat_ip
}
