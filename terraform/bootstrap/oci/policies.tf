locals {

  state_bucket      = "target.bucket.name = '${var.state_bucket_name}'"
  local_bucket      = "target.bucket.name = '${var.local_state_bucket_name}'"
  oke_key_condition = "target.key.id = '${oci_kms_key.oke_secrets.id}'"

  runner_grants = [
    { permission = "inspect compartments", scope = "compartment ${var.parent_compartment_name}" },

    { permission = "manage virtual-network-family", scope = "compartment network" },
    { permission = "manage bastion-family", scope = "compartment network" },
    # CreateBastion also checks these in the Bastion's compartment (Bastion IAM policy reference).
    { permission = "read instance-family", scope = "compartment network" },
    { permission = "read instance-agent-plugins", scope = "compartment network" },
    { permission = "inspect work-requests", scope = "compartment network" },

    { permission = "manage instance-family", scope = "compartment app" },
    { permission = "manage volume-family", scope = "compartment app" },

    # OKE cluster and node pool in app, on the VCN in network.
    { permission = "manage cluster-family", scope = "compartment app" },
    { permission = "use vnics", scope = "compartment app" },
    { permission = "use private-ips", scope = "compartment app" },
    { permission = "use network-security-groups", scope = "compartment app" },

    # The oke stack finds the Secrets encryption key by name (ListVaults, ListKeys) and the cluster creator needs
    # `read keys` on that key to set kms_key_id: https://docs.oracle.com/iaas/Content/ContEng/Concepts/contengpolicyconfig.htm
    # Never `use` or `manage`: nothing but bootstrap may change, disable or schedule the key for deletion.
    { permission = "inspect vaults", scope = "compartment app" },
    { permission = "inspect keys", scope = "compartment app" },
    { permission = "read keys", scope = "compartment app", conditions = [local.oke_key_condition] },

    { permission = "manage autonomous-databases", scope = "compartment app" },

    { permission = "read buckets", scope = "compartment terraform", conditions = [local.state_bucket] },
    { permission = "manage objects", scope = "compartment terraform", conditions = [local.state_bucket] },
    { permission = "read buckets", scope = "compartment terraform", conditions = [local.local_bucket] },
    { permission = "manage objects", scope = "compartment terraform", conditions = [local.local_bucket] },
  ]

  tunnel_group_grants = concat(
    [for p in ["vaults", "keys", "secret-family"] : { permission = "manage ${p}", scope = "compartment ${local.tunnel_compartment}" }],
    [
      for pair in setproduct(["functions-family", "repos"], [local.tunnel_compartment, local.tunnel_delivery_compartment]) :
      { permission = "manage ${pair[0]}", scope = "compartment ${pair[1]}" }
    ],
    [{ permission = "manage api-gateway-family", scope = "compartment ${local.tunnel_delivery_compartment}" }],
    # The functions' invoke log group lives in tunnel and holds the logs of both applications.
    [{ permission = "manage logging-family", scope = "compartment ${local.tunnel_compartment}" }],
    # The secret read alert: a service connector from the tunnel compartment's audit log to a Notifications topic
    # and its email subscription, all in tunnel. Creating a subscription needs `use` on the topic, which manage includes.
    [for p in ["serviceconnectors", "ons-topics"] : { permission = "manage ${p}", scope = "compartment ${local.tunnel_compartment}" }],
    # The overdue rotation alarms, in tunnel. Creating an alarm needs `read metrics` on the metric it queries.
    [for p in ["manage alarms", "read metrics"] : { permission = p, scope = "compartment ${local.tunnel_compartment}" }],
    # Creating a connector with an _Audit source needs read access to the audit events it reads (404 otherwise).
    # The change alert also reads tunnel-delivery's and the parent's audit log, where every policy lives (it covers the
    # parent's whole subtree, read-only).
    [for scope in [local.tunnel_compartment, local.tunnel_delivery_compartment, var.parent_compartment_name] : { permission = "read audit-events", scope = "compartment ${scope}" }],
    # Functions and API Gateway attach their VNICs to the functions subnet and its NSGs in network.
    [for p in ["subnets", "vnics", "network-security-groups"] : { permission = "use ${p}", scope = "compartment network" }],
  )

  group_statements = [
    for g in concat(local.runner_grants, local.tunnel_group_grants) :
    "Allow group ${var.group_name} to ${g.permission} in ${g.scope}${length(try(g.conditions, [])) > 0 ? " where all { ${join(", ", g.conditions)} }" : ""}"
  ]

  # Read-only, for the maintenance job: a drift plan of `network`, `oke` and `database` (with -lock=false, so it writes no lock
  # object) and the node image check. Only the laptop changes infrastructure, so never add `manage` here, nor a `use`
  # without a request.permission condition. Verbs come from the policy reference:
  # https://docs.oracle.com/en-us/iaas/Content/Identity/Reference/corepolicyreference.htm
  ci_grants = concat(
    [{ permission = "inspect compartments", scope = "compartment ${var.parent_compartment_name}" }],
    # `inspect` covers no NAT gateway operation, and GetBastion needs `read`.
    [
      for p in ["inspect vcns", "inspect subnets", "inspect route-tables", "inspect security-lists", "inspect service-gateways", "read nat-gateways", "read bastion"] :
      { permission = p, scope = "compartment network" }
    ],
    # Listing an NSG's rules needs `use`, which would also let CI change NSG membership.
    [
      for p in ["INSPECT", "READ", "LIST_SECURITY_RULES"] :
      { permission = "use network-security-groups", scope = "compartment network", conditions = ["request.permission = 'NETWORK_SECURITY_GROUP_${p}'"] }
    ],
    # `inspect instances` is for GetNodePoolOptions, `inspect instance-images` for GetImage.
    [
      for p in ["read clusters", "read cluster-node-pools", "inspect instances", "inspect instance-images", "inspect vaults", "inspect keys"] :
      { permission = p, scope = "compartment app" }
    ],
    [{ permission = "inspect autonomous-databases", scope = "compartment app" }],
    # The backend lists the bucket to find workspaces.
    [{ permission = "inspect objects", scope = "compartment terraform", conditions = [local.state_bucket] }],
    [
      for stack in ["network", "oke", "database"] :
      { permission = "read objects", scope = "compartment terraform", conditions = [local.state_bucket, "target.object.name = '${stack}/oci/terraform.tfstate'"] }
    ],
  )

  # Restrict every grant to this repository, branch and environment.
  ci_principal_conditions = concat(
    ["request.principal.type = 'identityfederateddomainapp'"],
    [for claim, value in local.ci_claims : "request.principal.${claim} = '${value}'"],
  )

  ci_statements = [
    for g in local.ci_grants :
    "Allow any-user to ${g.permission} in ${g.scope} where all { ${join(", ", concat(local.ci_principal_conditions, try(g.conditions, [])))} }"
  ]

  # VCN-Native pod networking acts as the cluster itself. Its cluster OCID doesn't exist yet when this
  # stack runs, so the grants are scoped by compartment and principal type instead of request.principal.id.
  oke_cluster_statements = [
    "Allow any-user to manage instances in compartment app where all { request.principal.type = 'cluster' }",
    "Allow any-user to use private-ips in compartment network where all { request.principal.type = 'cluster' }",
    "Allow any-user to use network-security-groups in compartment network where all { request.principal.type = 'cluster' }",
    # Encrypts and decrypts the cluster's Secrets with our key, and only that key (Oracle's documented form):
    # https://docs.oracle.com/iaas/Content/ContEng/Tasks/contengencryptingdata.htm
    "Allow any-user to use keys in compartment app where all { request.principal.type = 'cluster', ${local.oke_key_condition} }",
  ]

  tunnel_secret_api    = "target.secret.name = 'cloudflare-api-token'"
  tunnel_secret_tunnel = "target.secret.name = 'cloudflare-tunnel-token'"

  tunnel_statements = [
    "Allow dynamic-group ${local.tunnel_dynamic_groups.rotate_fn} to read secret-bundles in compartment ${local.tunnel_compartment} where any { ${local.tunnel_secret_api}, ${local.tunnel_secret_tunnel} }",
    "Allow dynamic-group ${local.tunnel_dynamic_groups.rotate_fn} to inspect secrets in compartment ${local.tunnel_compartment}",
    "Allow dynamic-group ${local.tunnel_dynamic_groups.rotate_fn} to use secrets in compartment ${local.tunnel_compartment} where ${local.tunnel_secret_tunnel}",
    "Allow dynamic-group ${local.tunnel_dynamic_groups.delivery_fn} to read secret-bundles in compartment ${local.tunnel_compartment} where ${local.tunnel_secret_tunnel}",
    # Publishes the tunnel token's age for the overdue rotation alarm. `use metrics` is the lowest verb that can post.
    "Allow dynamic-group ${local.tunnel_dynamic_groups.delivery_fn} to use metrics in compartment ${local.tunnel_compartment} where target.metrics.namespace = 'tunnel_token'",
    "Allow dynamic-group ${local.tunnel_dynamic_groups.secret} to use functions-family in compartment ${local.tunnel_compartment}",
    "Allow dynamic-group ${local.tunnel_dynamic_groups.gateway} to use functions-family in compartment ${local.tunnel_delivery_compartment}",
  ]

  # Lets the alert service connectors (in tunnel) publish to their topic (in tunnel). Oracle's default
  # policy for a Notifications target is this statement, scoped to the topic's compartment and the connector's compartment:
  # https://docs.oracle.com/iaas/Content/connector-hub/overview.htm
  tunnel_alert_statements = [
    "Allow any-user to use ons-topics in compartment ${local.tunnel_compartment} where all { request.principal.type = 'serviceconnector', request.principal.compartment.id = '${local.tunnel_compartment_id}' }",
    "Allow any-user to read log-content in compartment ${local.tunnel_compartment} where all { request.principal.type = 'serviceconnector', request.principal.compartment.id = '${local.tunnel_compartment_id}' }",
    # The change alert's connector (also in tunnel) reads the _Audit logs of tunnel-delivery and the parent compartment.
    "Allow any-user to read log-content in compartment ${local.tunnel_delivery_compartment} where all { request.principal.type = 'serviceconnector', request.principal.compartment.id = '${local.tunnel_compartment_id}' }",
    "Allow any-user to read log-content in compartment ${var.parent_compartment_name} where all { request.principal.type = 'serviceconnector', request.principal.compartment.id = '${local.tunnel_compartment_id}' }",
  ]

  # OCI Functions attaches function apps to the functions subnet and pulls their images from OCIR.
  faas_statements = [
    "Allow service faas to use virtual-network-family in compartment network",
    "Allow service faas to read repos in compartment ${local.tunnel_compartment}",
    "Allow service faas to read repos in compartment ${local.tunnel_delivery_compartment}",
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
        description    = "Scopes ${var.group_name} to the ${var.parent_compartment_name} compartments and the state buckets."
        compartment_id = local.compartment_keys.parent
        statements     = local.group_statements
        freeform_tags  = var.freeform_tags
      }
      "TERRAFORM-CI-POLICY" = {
        name           = "terraform-ci-policy"
        description    = "Read-only access for GitHub Actions runs of repository ${var.github_repository_id}, environment ${var.github_environment}, on ${local.github_ref}."
        compartment_id = local.compartment_keys.parent
        statements     = local.ci_statements
        freeform_tags  = var.freeform_tags
      }
      "OKE-CLUSTER-POLICY" = {
        name           = "oke-cluster-policy"
        description    = "Lets the OKE cluster in app manage its nodes and pod VNICs on the VCN in network, and use the Secrets encryption key."
        compartment_id = local.compartment_keys.parent
        statements     = local.oke_cluster_statements
        freeform_tags  = var.freeform_tags
      }
      "TUNNEL-TOKEN-POLICY" = {
        name           = "tunnel-token-policy"
        description    = "Least privilege for the tunnel token functions, the vault secrets that call them, the API gateway and the secret read and change alerts."
        compartment_id = local.compartment_keys.parent
        statements     = concat(local.tunnel_statements, local.tunnel_alert_statements)
        freeform_tags  = var.freeform_tags
      }
      "FUNCTIONS-SERVICE-POLICY" = {
        name           = "functions-service-policy"
        description    = "Lets OCI Functions attach the tunnel token functions to the functions subnet and pull their images."
        compartment_id = local.compartment_keys.parent
        statements     = local.faas_statements
        freeform_tags  = var.freeform_tags
      }
    }
  }

  depends_on = [module.groups, module.dynamic_groups]
}
