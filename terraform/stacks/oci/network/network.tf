locals {
  prefix   = "portfolio"
  vcn_cidr = "10.10.0.0/16"

  kubernetes_service_cidr = "10.240.0.0/16"

  subnet_cidrs = merge(
    {
      control_plane = "10.10.1.0/24"
      workers       = "10.10.4.0/22"
      management    = "10.10.9.0/24"
      functions     = "10.10.12.0/24"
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

  private_subnet = { prohibit_public_ip_on_vnic = true, prohibit_internet_ingress = true }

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
      functions = merge(local.private_subnet, {
        display_name       = "functions-subnet"
        dns_label          = "functions"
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
      egress_rules = [
        merge(local.stateful_tcp, { description = "Bastion endpoint to the private Kubernetes API.", dst = local.subnet_cidrs.control_plane, dst_type = "CIDR_BLOCK", dst_port_min = 6443, dst_port_max = 6443 }),
      ]
    }
  }

  network_security_groups = merge(
    {
      control_plane = {
        display_name = "control-plane-nsg"
        ingress_rules = {
          workers_api     = merge(local.stateful_tcp, { description = "Workers to the Kubernetes API.", src = "workers", src_type = "NETWORK_SECURITY_GROUP", dst_port_min = 6443, dst_port_max = 6443 })
          workers_oke     = merge(local.stateful_tcp, { description = "Workers to the OKE control plane.", src = "workers", src_type = "NETWORK_SECURITY_GROUP", dst_port_min = 12250, dst_port_max = 12250 })
          pods_api        = merge(local.stateful_tcp, { description = "Pods to the Kubernetes API.", src = "pods", src_type = "NETWORK_SECURITY_GROUP", dst_port_min = 6443, dst_port_max = 6443 })
          pods_oke        = merge(local.stateful_tcp, { description = "Pods to the OKE control plane.", src = "pods", src_type = "NETWORK_SECURITY_GROUP", dst_port_min = 12250, dst_port_max = 12250 })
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

      # The tunnel token's private API Gateway, which only pods may call.
      tunnel_gateway = {
        display_name = "tunnel-gateway"
        ingress_rules = {
          pods_https = merge(local.stateful_tcp, { description = "Pods to the tunnel token API Gateway.", src = "pods", src_type = "NETWORK_SECURITY_GROUP", dst_port_min = 443, dst_port_max = 443 })
        }
        egress_rules = {
          functions_https = merge(local.stateful_tcp, { description = "API Gateway to the tunnel token functions.", dst = "tunnel_functions", dst_type = "NETWORK_SECURITY_GROUP", dst_port_min = 443, dst_port_max = 443 })
          # The gateway invokes functions through the Functions service endpoint, not the function's VNIC.
          oci_https = merge(local.stateful_tcp, { description = "API Gateway to the Functions invoke endpoint through the Service Gateway.", dst = local.all_oci, dst_type = "SERVICE_CIDR_BLOCK", dst_port_min = 443, dst_port_max = 443 })
        }
      }

      # The tunnel token functions. Outbound HTTPS only: Cloudflare through the NAT Gateway, OCI services through the Service Gateway.
      tunnel_functions = {
        display_name = "tunnel-functions"
        ingress_rules = {
          gateway_https = merge(local.stateful_tcp, { description = "API Gateway to the functions.", src = "tunnel_gateway", src_type = "NETWORK_SECURITY_GROUP", dst_port_min = 443, dst_port_max = 443 })
        }
        egress_rules = {
          internet_https = merge(local.stateful_tcp, { description = "Functions to the Cloudflare API through the NAT Gateway.", dst = local.internet, dst_type = "CIDR_BLOCK", dst_port_min = 443, dst_port_max = 443 })
          oci_https      = merge(local.stateful_tcp, { description = "Functions to OCI services (Vault, OCIR) through the Service Gateway.", dst = local.all_oci, dst_type = "SERVICE_CIDR_BLOCK", dst_port_min = 443, dst_port_max = 443 })
        }
      }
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
              nat_gateways     = { NATGW = { block_traffic = false, display_name = "${local.prefix}-natgw" } }
              service_gateways = { SGW = { services = local.all_oci, display_name = "${local.prefix}-sgw" } }
            }
          }
        }
      }
    }
  }
}
