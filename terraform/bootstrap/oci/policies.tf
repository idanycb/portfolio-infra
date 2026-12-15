locals {

  state_bucket   = "target.bucket.name = '${var.state_bucket_name}'"
  ci_runs_bucket = "target.bucket.name = '${var.ci_runs_bucket_name}'"

  runner_grants = [
    { permission = "inspect compartments", scope = "compartment ${var.parent_compartment_name}" },

    { permission = "manage virtual-network-family", scope = "compartment network" },
    { permission = "manage network-load-balancers", scope = "compartment network" },
    { permission = "manage bastion-family", scope = "compartment network" },

    { permission = "manage instance-family", scope = "compartment app" },
    { permission = "manage volume-family", scope = "compartment app" },

    { permission = "read buckets", scope = "compartment terraform", conditions = [local.state_bucket] },
    { permission = "manage objects", scope = "compartment terraform", conditions = [local.state_bucket] },
  ]

  group_only_grants = [
    { permission = "read buckets", scope = "compartment terraform", conditions = [local.ci_runs_bucket] },
    { permission = "read objects", scope = "compartment terraform", conditions = [local.ci_runs_bucket] },
  ]
  ci_only_grants = [
    { permission = "manage objects", scope = "compartment terraform", conditions = [local.ci_runs_bucket, "request.permission = 'OBJECT_CREATE'"] },
  ]

  group_statements = [
    for g in concat(local.runner_grants, local.group_only_grants) :
    "Allow group ${var.group_name} to ${g.permission} in ${g.scope}${length(try(g.conditions, [])) > 0 ? " where all { ${join(", ", g.conditions)} }" : ""}"
  ]

  # Restrict every grant to this repository, branch and environment.
  ci_principal_conditions = concat(
    ["request.principal.type = 'identityfederateddomainapp'"],
    [for claim, value in local.ci_claims : "request.principal.${claim} = '${value}'"],
  )

  ci_statements = [
    for g in concat(local.runner_grants, local.ci_only_grants) :
    "Allow any-user to ${g.permission} in ${g.scope} where all { ${join(", ", concat(local.ci_principal_conditions, try(g.conditions, [])))} }"
  ]

  objectstorage_statements = [
    "Allow service objectstorage-${var.region} to manage object-family in compartment terraform",
  ]
}

module "policies" {
  source = "github.com/oci-landing-zones/terraform-oci-modules-iam//policies?ref=v0.3.5"

  tenancy_ocid            = var.tenancy_ocid
  compartments_dependency = { for k, id in local.compartment_ids : k => { id = id } }

  policies_configuration = {
    enable_cis_benchmark_checks = true

    supplied_policies = {
      "TERRAFORM-RUNNERS-POLICY" = {
        name           = "${var.group_name}-policy"
        description    = "Scopes ${var.group_name} to the ${var.parent_compartment_name} compartments, the state bucket and the CI run logs."
        compartment_id = local.compartment_keys.parent
        statements     = local.group_statements
        freeform_tags  = var.freeform_tags
      }
      "TERRAFORM-CI-POLICY" = {
        name           = "terraform-ci-policy"
        description    = "Same access for GitHub Actions runs of repository ${var.github_repository_id}, environment ${var.github_environment}, on ${local.github_ref}, plus writing run logs."
        compartment_id = local.compartment_keys.parent
        statements     = local.ci_statements
        freeform_tags  = var.freeform_tags
      }
      "OBJECTSTORAGE-LIFECYCLE-POLICY" = {
        name           = "objectstorage-lifecycle-policy"
        description    = "Lets Object Storage delete expired CI run logs in ${var.ci_runs_bucket_name}."
        compartment_id = local.compartment_keys.parent
        statements     = local.objectstorage_statements
        freeform_tags  = var.freeform_tags
      }
    }
  }

  depends_on = [module.groups]
}
