locals {
  tunnel_compartment_id          = local.compartment_ids[local.compartment_keys.tunnel]
  tunnel_delivery_compartment_id = local.compartment_ids[local.compartment_keys.tunnel_delivery]

  tunnel_dynamic_groups = {
    rotate_fn   = "tunnel-rotate-fn"
    delivery_fn = "tunnel-delivery-fn"
    secret      = "tunnel-token-secret"
    gateway     = "tunnel-gateway"
  }
}

module "dynamic_groups" {
  source = "github.com/oci-landing-zones/terraform-oci-modules-iam//dynamic-groups?ref=v0.3.5"

  tenancy_ocid = var.tenancy_ocid

  dynamic_groups_configuration = {
    default_freeform_tags = var.freeform_tags
    dynamic_groups = {
      TUNNEL-ROTATE-FN-DG = {
        name          = local.tunnel_dynamic_groups.rotate_fn
        description   = "Functions in the ${local.tunnel_compartment} compartment (the tunnel token rotation function)."
        matching_rule = "ALL {resource.type = 'fnfunc', resource.compartment.id = '${local.tunnel_compartment_id}'}"
      }
      TUNNEL-DELIVERY-FN-DG = {
        name          = local.tunnel_dynamic_groups.delivery_fn
        description   = "Functions in the ${local.tunnel_delivery_compartment} compartment (the tunnel token delivery function)."
        matching_rule = "ALL {resource.type = 'fnfunc', resource.compartment.id = '${local.tunnel_delivery_compartment_id}'}"
      }
      TUNNEL-TOKEN-SECRET-DG = {
        name          = local.tunnel_dynamic_groups.secret
        description   = "Vault secrets in the ${local.tunnel_compartment} compartment, which call the rotation function."
        matching_rule = "ALL {resource.type = 'vaultsecret', resource.compartment.id = '${local.tunnel_compartment_id}'}"
      }
      TUNNEL-GATEWAY-DG = {
        name          = local.tunnel_dynamic_groups.gateway
        description   = "API gateways in the ${local.tunnel_delivery_compartment} compartment, which call the delivery function."
        matching_rule = "ALL {resource.type = 'ApiGateway', resource.compartment.id = '${local.tunnel_delivery_compartment_id}'}"
      }
    }
  }
}
