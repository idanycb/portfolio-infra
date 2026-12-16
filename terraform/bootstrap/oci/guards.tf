# Cost guards. Quota families and names: https://docs.oracle.com/en-us/iaas/Content/Quotas/Concepts/resourcequotas_topic-Compute_Quotas.htm
# Compute and block storage quotas apply per availability domain.
resource "oci_limits_quota" "always_free" {
  compartment_id = var.tenancy_ocid
  name           = "${var.parent_compartment_name}-always-free"
  description    = "Caps ${var.parent_compartment_name} at the Always Free allowance and blocks load balancers."
  freeform_tags  = var.freeform_tags

  statements = [
    "set compute-core quota standard-a1-core-count to 4 in compartment ${var.parent_compartment_name}",
    "set compute-memory quota standard-a1-memory-count to 24 in compartment ${var.parent_compartment_name}",
    "set compute-core quota standard-e2-micro-core-count to 2 in compartment ${var.parent_compartment_name}",
    "set block-storage quota total-storage-gb to 200 in compartment ${var.parent_compartment_name}",
    "zero load-balancer quota /lb-*/ in compartment ${var.parent_compartment_name}",
  ]

  depends_on = [module.compartments]
}

# Keeps the tunnel token compartments within free usage: one default (virtual) vault, no virtual private vault,
# one API gateway, and one function app with one function and no provisioned concurrency.
# Kept apart from the quota above so a family name Oracle rejects cannot block the compute and load balancer caps.
resource "oci_limits_quota" "tunnel_free" {
  compartment_id = var.tenancy_ocid
  name           = "${local.tunnel_compartment}-always-free"
  description    = "Caps the ${local.tunnel_compartment} and ${local.tunnel_delivery_compartment} compartments at free Vault and API Gateway usage."
  freeform_tags  = var.freeform_tags

  statements = [
    "set kms quota virtual-vault-count to 1 in compartment ${var.parent_compartment_name}:${local.tunnel_compartment}",
    "zero kms quota virtual-vault-count in compartment ${var.parent_compartment_name}:${local.tunnel_delivery_compartment}",
    "zero kms quota virtual-private-vault-count in compartment ${var.parent_compartment_name}:${local.tunnel_compartment}",
    "zero kms quota virtual-private-vault-count in compartment ${var.parent_compartment_name}:${local.tunnel_delivery_compartment}",
    "zero api-gateway quota gateway-count in compartment ${var.parent_compartment_name}:${local.tunnel_compartment}",
    "set api-gateway quota gateway-count to 1 in compartment ${var.parent_compartment_name}:${local.tunnel_delivery_compartment}",
  ]

  depends_on = [module.compartments]
}

# Keeps the OKE secrets key within free usage: one default (virtual) vault in the app compartment and no private vault.
resource "oci_limits_quota" "oke_kms_free" {
  compartment_id = var.tenancy_ocid
  name           = "${local.oke_kms_vault_name}-always-free"
  description    = "Caps the app compartment at one free default Vault, for the OKE Secrets encryption key."
  freeform_tags  = var.freeform_tags

  statements = [
    "set kms quota virtual-vault-count to 1 in compartment ${var.parent_compartment_name}:app",
    "zero kms quota virtual-private-vault-count in compartment ${var.parent_compartment_name}:app",
  ]

  depends_on = [module.compartments]
}

resource "oci_limits_quota" "tunnel_functions" {
  compartment_id = var.tenancy_ocid
  name           = "${local.tunnel_compartment}-functions-free"
  description    = "Caps the ${local.tunnel_compartment} and ${local.tunnel_delivery_compartment} compartments at one function app and one function each."
  freeform_tags  = var.freeform_tags

  statements = [
    "set faas quota application-count to 1 in compartment ${var.parent_compartment_name}:${local.tunnel_compartment}",
    "set faas quota application-count to 1 in compartment ${var.parent_compartment_name}:${local.tunnel_delivery_compartment}",
    "set faas quota function-count to 1 in compartment ${var.parent_compartment_name}:${local.tunnel_compartment}",
    "set faas quota function-count to 1 in compartment ${var.parent_compartment_name}:${local.tunnel_delivery_compartment}",
  ]

  depends_on = [module.compartments]
}

# Targets the whole tenancy, so spend outside the portfolio compartments (where quotas don't reach) also alerts.
resource "oci_budget_budget" "tenancy" {
  compartment_id = var.tenancy_ocid
  display_name   = "${var.parent_compartment_name}-monthly"
  description    = "Alerts when actual spend in the tenancy reaches ${var.budget_alert_usd}."
  freeform_tags  = var.freeform_tags

  amount       = var.budget_alert_usd
  reset_period = "MONTHLY"
  target_type  = "COMPARTMENT"
  targets      = [var.tenancy_ocid]
}

resource "oci_budget_alert_rule" "actual_spend" {
  budget_id      = oci_budget_budget.tenancy.id
  display_name   = "actual-spend-reached"
  freeform_tags  = var.freeform_tags
  type           = "ACTUAL"
  threshold      = 100
  threshold_type = "PERCENTAGE"
  recipients     = var.budget_alert_email
  message        = "Spend in the tenancy reached ${var.budget_alert_usd} this month. Check for resources outside the Always Free allowance."
}
