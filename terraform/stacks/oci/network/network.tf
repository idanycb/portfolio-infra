locals {
  prefix   = "portfolio"
  vcn_cidr = "10.10.0.0/16"

  kubernetes_service_cidr = "10.240.0.0/16"

  subnet_cidrs = merge(
    {
      edge          = "10.10.0.0/24"
      control_plane = "10.10.1.0/24"
      workers       = "10.10.4.0/22"
      management    = "10.10.9.0/24"
      pods          = "10.10.32.0/19"
    },
    var.enable_data_subnet ? { data = "10.10.8.0/24" } : {},
  )

  tags = {
    "project"     = "portfolio"
    "environment" = "prod"
    "managed-by"  = "terraform"
    "stack"       = "network"
  }

  stateful_tcp = { protocol = "TCP", stateless = false }
  stateful_udp = { protocol = "UDP", stateless = false }
  path_mtu     = { protocol = "ICMP", stateless = false, icmp_type = 3, icmp_code = 4 }
  all_oci      = "all-services"
  internet     = "0.0.0.0/0"
  internet_v6  = "::/0"

  private_subnet = { prohibit_public_ip_on_vnic = true, prohibit_internet_ingress = true }

  # edge is not here: it is a root resource (oci_core_subnet.edge) because its IPv6 /64 comes from the VCN.
  subnets = merge(
    {
      control_plane = merge(local.private_subnet, {
        display_name       = "control-plane-subnet"
        dns_label          = "controlplane"
        route_table_key    = "control_plane"
        security_list_keys = ["empty"]
      })
      workers = merge(local.private_subnet, {
        display_name       = "workers-subnet"
        dns_label          = "workers"
        route_table_key    = "private"
        security_list_keys = ["empty"]
      })
      pods = merge(local.private_subnet, {
        display_name       = "pods-subnet"
        dns_label          = "pods"
        route_table_key    = "private"
        security_list_keys = ["empty"]
      })
      management = merge(local.private_subnet, {
        display_name       = "management-subnet"
        dns_label          = "management"
        route_table_key    = "private"
        security_list_keys = ["management"]
      })
    },
    var.enable_data_subnet ? {
      data = merge(local.private_subnet, {
        display_name       = "data-subnet"
        dns_label          = "data"
        route_table_key    = "isolated"
        security_list_keys = ["empty"]
      })
    } : {},
  )

  route_tables = merge(
    {
      edge = {
        display_name = "edge-rt"
        route_rules = {
          internet_v6 = { network_entity_id = "IGW", destination = local.internet_v6, destination_type = "CIDR_BLOCK", description = "IPv6 internet through the Internet Gateway." }
          internet    = { network_entity_id = "NATGW", destination = local.internet, destination_type = "CIDR_BLOCK", description = "IPv4 internet through the NAT Gateway." }
        }
      }
      private = {
        display_name = "private-rt"
        route_rules = {
          internet     = { network_entity_id = "NATGW", destination = local.internet, destination_type = "CIDR_BLOCK", description = "Outbound internet through the NAT Gateway." }
          oci_services = { network_entity_id = "SGW", destination = local.all_oci, destination_type = "SERVICE_CIDR_BLOCK", description = "All regional OCI services through the Service Gateway." }
        }
      }
      control_plane = {
        display_name = "control-plane-rt"
        route_rules = {
          oci_services = { network_entity_id = "SGW", destination = local.all_oci, destination_type = "SERVICE_CIDR_BLOCK", description = "All regional OCI services through the Service Gateway." }
        }
      }
    },
    var.enable_data_subnet ? {
      isolated = { display_name = "isolated-rt", route_rules = {} }
    } : {},
  )

  # Bastion cannot join an NSG, so its egress rules live on the management subnet.
  security_lists = {
    empty = { display_name = "empty-sl", ingress_rules = [], egress_rules = [] }
    management = {
      display_name  = "management-sl"
      ingress_rules = []
      egress_rules = var.enable_bastion ? [
        merge(local.stateful_tcp, { description = "Bastion endpoint to the private Kubernetes API.", dst = local.subnet_cidrs.control_plane, dst_type = "CIDR_BLOCK", dst_port_min = 6443, dst_port_max = 6443 }),
        merge(local.stateful_tcp, { description = "Bastion endpoint to SSH on the Tailscale VM.", dst = local.subnet_cidrs.edge, dst_type = "CIDR_BLOCK", dst_port_min = 22, dst_port_max = 22 }),
      ] : []
    }
  }

  network_security_groups = merge(
    {
      edge = {
        display_name = "edge-nsg"
        ingress_rules = {
          tailscale = merge(local.stateful_udp, { description = "Tailscale direct connections over IPv6.", src = local.internet_v6, src_type = "CIDR_BLOCK", dst_port_min = 41641, dst_port_max = 41641 })
        }
        egress_rules = {
          internet    = { description = "IPv4 egress through the NAT Gateway and to private subnets.", protocol = "ALL", stateless = false, dst = local.internet, dst_type = "CIDR_BLOCK" }
          internet_v6 = { description = "IPv6 egress to the internet.", protocol = "ALL", stateless = false, dst = local.internet_v6, dst_type = "CIDR_BLOCK" }
        }
      }

      control_plane = {
        display_name = "control-plane-nsg"
        ingress_rules = {
          workers_api     = merge(local.stateful_tcp, { description = "Workers to the Kubernetes API.", src = "workers", src_type = "NETWORK_SECURITY_GROUP", dst_port_min = 6443, dst_port_max = 6443 })
          workers_oke     = merge(local.stateful_tcp, { description = "Workers to the OKE control plane.", src = "workers", src_type = "NETWORK_SECURITY_GROUP", dst_port_min = 12250, dst_port_max = 12250 })
          pods_api        = merge(local.stateful_tcp, { description = "Pods to the Kubernetes API.", src = "pods", src_type = "NETWORK_SECURITY_GROUP", dst_port_min = 6443, dst_port_max = 6443 })
          pods_oke        = merge(local.stateful_tcp, { description = "Pods to the OKE control plane.", src = "pods", src_type = "NETWORK_SECURITY_GROUP", dst_port_min = 12250, dst_port_max = 12250 })
          edge_api        = merge(local.stateful_tcp, { description = "Tailscale VM to the Kubernetes API.", src = "edge", src_type = "NETWORK_SECURITY_GROUP", dst_port_min = 6443, dst_port_max = 6443 })
          workers_pathmtu = merge(local.path_mtu, { description = "Path MTU discovery from workers.", src = "workers", src_type = "NETWORK_SECURITY_GROUP" })
        }
        egress_rules = {
          oci_services    = merge(local.stateful_tcp, { description = "Kubernetes API endpoint to OKE.", dst = local.all_oci, dst_type = "SERVICE_CIDR_BLOCK", dst_port_min = 443, dst_port_max = 443 })
          workers_kubelet = merge(local.stateful_tcp, { description = "Kubernetes API endpoint to kubelet.", dst = "workers", dst_type = "NETWORK_SECURITY_GROUP", dst_port_min = 10250, dst_port_max = 10250 })
          workers_pathmtu = merge(local.path_mtu, { description = "Path MTU discovery to workers.", dst = "workers", dst_type = "NETWORK_SECURITY_GROUP" })
          pods_all        = { description = "Kubernetes API endpoint to pods, including webhooks.", protocol = "ALL", stateless = false, dst = "pods", dst_type = "NETWORK_SECURITY_GROUP" }
        }
      }

      workers = {
        display_name = "workers-nsg"
        ingress_rules = {
          workers_all           = { description = "All traffic between workers.", protocol = "ALL", stateless = false, src = "workers", src_type = "NETWORK_SECURITY_GROUP" }
          pods_all              = { description = "Pods to workers, including kubelet and hostNetwork pods.", protocol = "ALL", stateless = false, src = "pods", src_type = "NETWORK_SECURITY_GROUP" }
          control_plane_kubelet = merge(local.stateful_tcp, { description = "Kubernetes API endpoint to kubelet.", src = "control_plane", src_type = "NETWORK_SECURITY_GROUP", dst_port_min = 10250, dst_port_max = 10250 })
          pathmtu               = merge(local.path_mtu, { description = "Path MTU discovery.", src = local.internet, src_type = "CIDR_BLOCK" })
        }
        egress_rules = {
          workers_all       = { description = "All traffic between workers.", protocol = "ALL", stateless = false, dst = "workers", dst_type = "NETWORK_SECURITY_GROUP" }
          pods_all          = { description = "Workers to pods on any node.", protocol = "ALL", stateless = false, dst = "pods", dst_type = "NETWORK_SECURITY_GROUP" }
          control_plane_api = merge(local.stateful_tcp, { description = "Workers to the Kubernetes API.", dst = "control_plane", dst_type = "NETWORK_SECURITY_GROUP", dst_port_min = 6443, dst_port_max = 6443 })
          control_plane_oke = merge(local.stateful_tcp, { description = "Workers to the OKE control plane.", dst = "control_plane", dst_type = "NETWORK_SECURITY_GROUP", dst_port_min = 12250, dst_port_max = 12250 })
          oci_services      = merge(local.stateful_tcp, { description = "Workers to OKE, OCIR, Object Storage and OS package mirrors.", dst = local.all_oci, dst_type = "SERVICE_CIDR_BLOCK" })
          internet_https    = merge(local.stateful_tcp, { description = "HTTPS egress for external registries and packages.", dst = local.internet, dst_type = "CIDR_BLOCK", dst_port_min = 443, dst_port_max = 443 })
          pathmtu           = merge(local.path_mtu, { description = "Path MTU discovery.", dst = local.internet, dst_type = "CIDR_BLOCK" })
        }
      }

      pods = {
        display_name = "pods-nsg"
        ingress_rules = {
          pods_all          = { description = "All traffic between pods.", protocol = "ALL", stateless = false, src = "pods", src_type = "NETWORK_SECURITY_GROUP" }
          workers_all       = { description = "Workers to pods on any node.", protocol = "ALL", stateless = false, src = "workers", src_type = "NETWORK_SECURITY_GROUP" }
          control_plane_all = { description = "Kubernetes API endpoint to pods, including webhooks.", protocol = "ALL", stateless = false, src = "control_plane", src_type = "NETWORK_SECURITY_GROUP" }
          edge_tcp          = merge(local.stateful_tcp, { description = "Tailscale VM to pods; Calico decides per namespace.", src = "edge", src_type = "NETWORK_SECURITY_GROUP" })
        }
        egress_rules = {
          pods_all             = { description = "All traffic between pods.", protocol = "ALL", stateless = false, dst = "pods", dst_type = "NETWORK_SECURITY_GROUP" }
          workers_all          = { description = "Pods to workers, including kubelet and hostNetwork pods.", protocol = "ALL", stateless = false, dst = "workers", dst_type = "NETWORK_SECURITY_GROUP" }
          control_plane_api    = merge(local.stateful_tcp, { description = "Pods to the Kubernetes API.", dst = "control_plane", dst_type = "NETWORK_SECURITY_GROUP", dst_port_min = 6443, dst_port_max = 6443 })
          control_plane_oke    = merge(local.stateful_tcp, { description = "Pods to the OKE control plane.", dst = "control_plane", dst_type = "NETWORK_SECURITY_GROUP", dst_port_min = 12250, dst_port_max = 12250 })
          oci_services         = merge(local.stateful_tcp, { description = "Pods to OCI services.", dst = local.all_oci, dst_type = "SERVICE_CIDR_BLOCK" })
          oci_services_pathmtu = merge(local.path_mtu, { description = "Path MTU discovery to OCI services.", dst = local.all_oci, dst_type = "SERVICE_CIDR_BLOCK" })
          internet_https       = merge(local.stateful_tcp, { description = "HTTPS egress for application dependencies.", dst = local.internet, dst_type = "CIDR_BLOCK", dst_port_min = 443, dst_port_max = 443 })
          cloudflared_tcp      = merge(local.stateful_tcp, { description = "cloudflared to the Cloudflare tunnel edge.", dst = local.internet, dst_type = "CIDR_BLOCK", dst_port_min = 7844, dst_port_max = 7844 })
          cloudflared_udp      = merge(local.stateful_udp, { description = "cloudflared QUIC to the Cloudflare tunnel edge.", dst = local.internet, dst_type = "CIDR_BLOCK", dst_port_min = 7844, dst_port_max = 7844 })
        }
      }

      management = { display_name = "management-nsg", ingress_rules = {}, egress_rules = {} }
    },
    var.enable_data_subnet ? {
      data = { display_name = "data-nsg", ingress_rules = {}, egress_rules = {} }
    } : {},
  )
}

module "network" {
  source = "github.com/oci-landing-zones/terraform-oci-modules-networking?ref=v0.9.2"

  network_configuration = {
    default_compartment_id    = local.compartment_ids.network
    default_freeform_tags     = local.tags
    default_enable_cis_checks = true

    network_configuration_categories = {
      (local.prefix) = {
        vcns = {
          (local.prefix) = {
            display_name   = "${local.prefix}-vcn"
            cidr_blocks    = [local.vcn_cidr]
            dns_label      = local.prefix
            is_ipv6enabled = true

            default_security_list = { ingress_rules = [], egress_rules = [] }

            subnets = {
              for key, subnet in local.subnets : key => merge(subnet, { cidr_block = local.subnet_cidrs[key] })
            }
            route_tables            = local.route_tables
            security_lists          = local.security_lists
            network_security_groups = local.network_security_groups

            vcn_specific_gateways = {
              internet_gateways = { IGW = { enabled = true, display_name = "${local.prefix}-igw" } }
              nat_gateways      = { NATGW = { block_traffic = false, display_name = "${local.prefix}-natgw" } }
              service_gateways  = { SGW = { services = local.all_oci, display_name = "${local.prefix}-sgw" } }
            }
          }
        }
      }
    }
  }
}

# Read after the module's changes: when IPv6 is first enabled on an existing VCN, the module output still holds the
# empty pre-update list at plan time, while this read waits for apply and returns the /56 OCI allocated.
data "oci_core_vcn" "this" {
  vcn_id     = module.network.provisioned_vcn_ids[local.prefix].id
  depends_on = [module.network]
}

moved {
  from = module.network.oci_core_subnet.these["edge"]
  to   = oci_core_subnet.edge
}

# The module takes subnet ipv6cidr_blocks only as static input, but the VCN's /56 is allocated by OCI at apply.
# Passing it back into the module would be a cycle, so edge lives here and reuses the module's route table and empty security list.
resource "oci_core_subnet" "edge" {
  compartment_id             = local.compartment_ids.network
  vcn_id                     = module.network.provisioned_vcn_ids[local.prefix].id
  display_name               = "edge-subnet"
  dns_label                  = "edge"
  cidr_block                 = local.subnet_cidrs.edge
  ipv6cidr_blocks            = [cidrsubnet(data.oci_core_vcn.this.ipv6cidr_blocks[0], 8, 0)]
  prohibit_public_ip_on_vnic = false
  prohibit_internet_ingress  = false
  route_table_id             = module.network.provisioned_route_table_ids["edge"].id
  security_list_ids          = [module.network.provisioned_security_list_ids["empty"].id]
  freeform_tags              = local.tags
}
