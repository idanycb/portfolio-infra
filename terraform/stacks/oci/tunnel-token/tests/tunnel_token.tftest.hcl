# Key properties of the tunnel-token stack, offline: the oci and tls providers and the network stack's
# remote state are mocked, so no credentials, state or cloud calls. The OCI lookups that confirm the remote
# state's subnet, NSGs and NAT Gateway are mocked as well.
#
# Run:  .claude/skills/verify-terraform/scripts/verify.sh offline stacks/oci/tunnel-token

mock_provider "oci" {
  override_data {
    target = data.oci_identity_compartments.accessible
    values = {
      compartments = [
        { id = "ocid1.compartment.oc1..portfolio", name = "portfolio", compartment_id = "ocid1.tenancy.oc1..mock" },
        { id = "ocid1.compartment.oc1..tunnel", name = "tunnel", compartment_id = "ocid1.compartment.oc1..portfolio" },
        { id = "ocid1.compartment.oc1..delivery", name = "tunnel-delivery", compartment_id = "ocid1.compartment.oc1..portfolio" },
        { id = "ocid1.compartment.oc1..network", name = "network", compartment_id = "ocid1.compartment.oc1..portfolio" },
      ]
    }
  }

  # What OCI says about the IDs in the network stack's remote state, which CI can write.
  override_data {
    target = data.oci_core_subnet.functions
    values = {
      id             = "ocid1.subnet.oc1..functions"
      compartment_id = "ocid1.compartment.oc1..network"
      vcn_id         = "ocid1.vcn.oc1..main"
    }
  }

  override_data {
    target = data.oci_core_network_security_group.tunnel_gateway
    values = {
      id             = "ocid1.networksecuritygroup.oc1..gateway"
      compartment_id = "ocid1.compartment.oc1..network"
      vcn_id         = "ocid1.vcn.oc1..main"
    }
  }

  override_data {
    target = data.oci_core_network_security_group.tunnel_functions
    values = {
      id             = "ocid1.networksecuritygroup.oc1..functions"
      compartment_id = "ocid1.compartment.oc1..network"
      vcn_id         = "ocid1.vcn.oc1..main"
    }
  }

  override_data {
    target = data.oci_core_nat_gateways.this
    values = {
      nat_gateways = [{ id = "ocid1.natgateway.oc1..mock", nat_ip = "203.0.113.10", vcn_id = "ocid1.vcn.oc1..main", compartment_id = "ocid1.compartment.oc1..network", state = "AVAILABLE" }]
    }
  }

  override_resource {
    target = oci_kms_vault.this
    values = {
      id                  = "ocid1.vault.oc1..mock"
      management_endpoint = "https://mock-management.kms.us-chicago-1.oraclecloud.com"
    }
  }

  override_resource {
    target = oci_functions_function.rotate
    values = { id = "ocid1.fnfunc.oc1..rotate" }
  }

  override_resource {
    target = oci_functions_function.token
    values = { id = "ocid1.fnfunc.oc1..token" }
  }

  override_resource {
    target = oci_apigateway_gateway.this
    values = {
      id       = "ocid1.apigateway.oc1..mock"
      hostname = "mock.apigateway.us-chicago-1.oci.customer-oci.com"
    }
  }
}

mock_provider "tls" {
  override_resource {
    target = tls_private_key.placeholder
    values = {
      public_key_pem = "-----BEGIN PUBLIC KEY-----\nMOCK\n-----END PUBLIC KEY-----\n"
    }
  }
}

override_data {
  target = data.terraform_remote_state.network
  values = {
    outputs = {
      # Deliberately not the NAT Gateway's real IP (203.0.113.10): the stack must not use it.
      nat_gateway_public_ip = "198.51.100.99"
      subnet_ids = {
        functions = "ocid1.subnet.oc1..functions"
        pods      = "ocid1.subnet.oc1..pods"
      }
      nsg_ids = {
        tunnel_gateway   = "ocid1.networksecuritygroup.oc1..gateway"
        tunnel_functions = "ocid1.networksecuritygroup.oc1..functions"
      }
    }
  }
}

variables {
  region         = "us-chicago-1"
  oci_profile    = "MOCK"
  tenancy_ocid   = "ocid1.tenancy.oc1..mock"
  cluster_issuer = "https://kubernetes.default.svc.cluster.local"
  alert_email    = "alerts@example.com"
  rotate_image   = "us-chicago-1.ocir.io/ns/tunnel-rotate:20260101-000000@sha256:1111111111111111111111111111111111111111111111111111111111111111"
  token_image    = "us-chicago-1.ocir.io/ns/tunnel-token:20260101-000000@sha256:2222222222222222222222222222222222222222222222222222222222222222"
}

run "gateway_is_private_in_the_functions_subnet" {
  command = apply

  assert {
    condition     = oci_apigateway_gateway.this.endpoint_type == "PRIVATE"
    error_message = "EXPOSURE: the gateway must be PRIVATE, with no public endpoint."
  }

  assert {
    condition = (
      oci_apigateway_gateway.this.subnet_id == "ocid1.subnet.oc1..functions" &&
      toset(oci_apigateway_gateway.this.network_security_group_ids) == toset(["ocid1.networksecuritygroup.oc1..gateway"])
    )
    error_message = "The gateway must sit in the functions subnet behind the tunnel-gateway NSG."
  }

  assert {
    condition     = oci_apigateway_gateway.this.compartment_id == "ocid1.compartment.oc1..delivery"
    error_message = "The gateway belongs in the tunnel-delivery compartment."
  }
}

run "each_route_checks_issuer_audience_and_its_own_subject" {
  command = apply

  assert {
    condition     = length(oci_apigateway_deployment.this) == 2 && oci_apigateway_deployment.this["token"].path_prefix == "/token" && oci_apigateway_deployment.this["version"].path_prefix == "/version"
    error_message = "There must be exactly two deployments, /token and /version."
  }

  assert {
    condition = alltrue([
      for d in values(oci_apigateway_deployment.this) :
      d.specification[0].request_policies[0].authentication[0].type == "TOKEN_AUTHENTICATION" &&
      d.specification[0].request_policies[0].authentication[0].validation_policy[0].type == "STATIC_KEYS" &&
      d.specification[0].request_policies[0].authentication[0].is_anonymous_access_allowed == false &&
      d.specification[0].request_policies[0].authentication[0].token_header == "Authorization" &&
      d.specification[0].request_policies[0].authentication[0].token_auth_scheme == "Bearer"
    ])
    error_message = "Every deployment must require a Bearer JWT in Authorization, checked against static keys, with no anonymous access."
  }

  assert {
    condition = alltrue([
      for d in values(oci_apigateway_deployment.this) :
      toset(d.specification[0].request_policies[0].authentication[0].validation_policy[0].additional_validation_policy[0].audiences) == toset(["tunnel-token"]) &&
      toset(d.specification[0].request_policies[0].authentication[0].validation_policy[0].additional_validation_policy[0].issuers) == toset(["https://kubernetes.default.svc.cluster.local"])
    ])
    error_message = "The audience must be tunnel-token and the issuer the cluster's."
  }

  assert {
    condition = (
      oci_apigateway_deployment.this["token"].specification[0].request_policies[0].authentication[0].validation_policy[0].additional_validation_policy[0].verify_claims[0].key == "sub" &&
      toset(oci_apigateway_deployment.this["token"].specification[0].request_policies[0].authentication[0].validation_policy[0].additional_validation_policy[0].verify_claims[0].values) == toset(["system:serviceaccount:cloudflared:cloudflared"]) &&
      oci_apigateway_deployment.this["token"].specification[0].request_policies[0].authentication[0].validation_policy[0].additional_validation_policy[0].verify_claims[0].is_required == true
    )
    error_message = "/token must require sub = system:serviceaccount:cloudflared:cloudflared."
  }

  assert {
    condition = (
      oci_apigateway_deployment.this["version"].specification[0].request_policies[0].authentication[0].validation_policy[0].additional_validation_policy[0].verify_claims[0].key == "sub" &&
      toset(oci_apigateway_deployment.this["version"].specification[0].request_policies[0].authentication[0].validation_policy[0].additional_validation_policy[0].verify_claims[0].values) == toset(["system:serviceaccount:cloudflared:tunnel-token-watcher"]) &&
      oci_apigateway_deployment.this["version"].specification[0].request_policies[0].authentication[0].validation_policy[0].additional_validation_policy[0].verify_claims[0].is_required == true
    )
    error_message = "/version must require sub = system:serviceaccount:cloudflared:tunnel-token-watcher."
  }

  assert {
    condition = alltrue([
      for d in values(oci_apigateway_deployment.this) :
      length(d.specification[0].routes) == 1 &&
      toset(d.specification[0].routes[0].methods) == toset(["GET"]) &&
      d.specification[0].routes[0].backend[0].type == "ORACLE_FUNCTIONS_BACKEND" &&
      d.specification[0].routes[0].backend[0].function_id == "ocid1.fnfunc.oc1..token"
    ])
    error_message = "Each deployment is one GET route to the delivery function."
  }

  assert {
    condition = alltrue([
      for d in values(oci_apigateway_deployment.this) :
      d.specification[0].routes[0].request_policies[0].header_transformations[0].set_headers[0].items[0].name == "Authorization" &&
      toset(d.specification[0].routes[0].request_policies[0].header_transformations[0].set_headers[0].items[0].values) == toset(["$${request.headers[Authorization]}"])
    ])
    error_message = "The Authorization header must be passed on to the delivery function."
  }

  assert {
    condition     = alltrue([for d in values(oci_apigateway_deployment.this) : d.compartment_id == "ocid1.compartment.oc1..delivery"])
    error_message = "Deployments belong in the tunnel-delivery compartment."
  }
}

run "the_tunnel_token_rotates_through_the_rotation_function_every_7_days" {
  command = apply

  assert {
    condition = (
      oci_vault_secret.tunnel_token.secret_name == "cloudflare-tunnel-token" &&
      oci_vault_secret.tunnel_token.rotation_config[0].is_scheduled_rotation_enabled == true &&
      oci_vault_secret.tunnel_token.rotation_config[0].rotation_interval == "P7D" &&
      oci_vault_secret.tunnel_token.rotation_config[0].target_system_details[0].target_system_type == "FUNCTION" &&
      oci_vault_secret.tunnel_token.rotation_config[0].target_system_details[0].function_id == "ocid1.fnfunc.oc1..rotate"
    )
    error_message = "cloudflare-tunnel-token must rotate on a schedule every P7D through the tunnel-rotate function."
  }

  assert {
    condition     = oci_vault_secret.api_token.secret_name == "cloudflare-api-token" && length(oci_vault_secret.api_token.rotation_config) == 0
    error_message = "cloudflare-api-token has no rotation: the laptop rotates it."
  }

  assert {
    condition = alltrue([
      for s in [oci_vault_secret.api_token, oci_vault_secret.tunnel_token] :
      s.secret_content[0].content == base64encode("placeholder") && s.compartment_id == "ocid1.compartment.oc1..tunnel" && s.vault_id == "ocid1.vault.oc1..mock"
    ])
    error_message = "Both secrets start with placeholder content in the tunnel compartment's vault."
  }
}

run "vault_and_key_are_free_tier_software" {
  command = apply

  assert {
    condition     = oci_kms_vault.this.vault_type == "DEFAULT" && oci_kms_vault.this.display_name == "tunnel-vault"
    error_message = "COST: the vault must be the DEFAULT (free) type, not a virtual private vault."
  }

  assert {
    condition = (
      oci_kms_key.this.display_name == "tunnel-key" &&
      oci_kms_key.this.protection_mode == "SOFTWARE" &&
      oci_kms_key.this.key_shape[0].algorithm == "AES" &&
      oci_kms_key.this.key_shape[0].length == 32
    )
    error_message = "COST: the key must be AES-256 with SOFTWARE protection (HSM keys cost money)."
  }

  assert {
    condition     = oci_kms_vault.this.compartment_id == "ocid1.compartment.oc1..tunnel" && oci_kms_key.this.compartment_id == "ocid1.compartment.oc1..tunnel"
    error_message = "The vault and key belong in the tunnel compartment."
  }
}

run "functions_are_small_arm_functions_in_the_functions_subnet" {
  command = apply

  assert {
    condition     = oci_functions_application.rotate.shape == "GENERIC_ARM" && oci_functions_application.delivery.shape == "GENERIC_ARM"
    error_message = "COST: both applications must use the GENERIC_ARM shape the arm64 images are built for."
  }

  assert {
    condition = alltrue([
      for a in [oci_functions_application.rotate, oci_functions_application.delivery] :
      toset(a.subnet_ids) == toset(["ocid1.subnet.oc1..functions"]) && toset(a.network_security_group_ids) == toset(["ocid1.networksecuritygroup.oc1..functions"])
    ])
    error_message = "Functions must run in the functions subnet behind the tunnel-functions NSG."
  }

  assert {
    condition = (
      oci_functions_application.rotate.compartment_id == "ocid1.compartment.oc1..tunnel" &&
      oci_functions_application.rotate.display_name == "tunnel-rotate" &&
      oci_functions_application.delivery.compartment_id == "ocid1.compartment.oc1..delivery" &&
      oci_functions_application.delivery.display_name == "tunnel-delivery"
    )
    error_message = "tunnel-rotate lives in tunnel, tunnel-delivery in tunnel-delivery."
  }

  assert {
    condition = (
      oci_functions_function.rotate.display_name == "tunnel-rotate" &&
      oci_functions_function.rotate.image == "us-chicago-1.ocir.io/ns/tunnel-rotate:20260101-000000" &&
      oci_functions_function.rotate.image_digest == "sha256:1111111111111111111111111111111111111111111111111111111111111111" &&
      oci_functions_function.rotate.memory_in_mbs == "256" &&
      oci_functions_function.rotate.config == tomap({ VAULT_ID = "ocid1.vault.oc1..mock", SECRET_COMPARTMENT_ID = "ocid1.compartment.oc1..tunnel", CLUSTER_EGRESS_IP = "203.0.113.10" })
    )
    error_message = "tunnel-rotate needs its image, a small memory size, VAULT_ID, SECRET_COMPARTMENT_ID and the NAT gateway's IP as CLUSTER_EGRESS_IP."
  }

  assert {
    condition = (
      oci_functions_function.token.display_name == "tunnel-token" &&
      oci_functions_function.token.image == "us-chicago-1.ocir.io/ns/tunnel-token:20260101-000000" &&
      oci_functions_function.token.image_digest == "sha256:2222222222222222222222222222222222222222222222222222222222222222" &&
      oci_functions_function.token.memory_in_mbs == "256" &&
      oci_functions_function.token.config == tomap({ VAULT_ID = "ocid1.vault.oc1..mock", METRIC_COMPARTMENT_ID = "ocid1.compartment.oc1..tunnel" })
    )
    error_message = "tunnel-token needs its image, a small memory size, VAULT_ID and METRIC_COMPARTMENT_ID."
  }
}

run "both_applications_keep_short_invoke_logs" {
  command = apply

  assert {
    condition = alltrue([
      for key, app in { rotate = oci_functions_application.rotate.id, delivery = oci_functions_application.delivery.id } :
      oci_logging_log.invoke[key].is_enabled && oci_logging_log.invoke[key].retention_duration == 30 &&
      oci_logging_log.invoke[key].configuration[0].source[0].service == "functions" &&
      oci_logging_log.invoke[key].configuration[0].source[0].category == "invoke" &&
      oci_logging_log.invoke[key].configuration[0].source[0].resource == app
    ])
    error_message = "Each function application needs an enabled invoke log with the shortest (30 day) retention."
  }

  assert {
    condition     = oci_logging_log_group.functions.compartment_id == "ocid1.compartment.oc1..tunnel"
    error_message = "The invoke log group lives in tunnel, where the TERRAFORM group may manage logging."
  }
}

run "unexpected_secret_reads_email_the_operator" {
  command = apply

  assert {
    condition = (
      oci_ons_subscription.secret_reads_email.protocol == "EMAIL" &&
      oci_ons_subscription.secret_reads_email.endpoint == "alerts@example.com" &&
      oci_ons_subscription.secret_reads_email.topic_id == oci_ons_notification_topic.secret_reads.id &&
      oci_ons_notification_topic.secret_reads.compartment_id == "ocid1.compartment.oc1..tunnel"
    )
    error_message = "The alert topic lives in tunnel and has one EMAIL subscription to alert_email."
  }

  assert {
    condition = (
      oci_sch_service_connector.secret_reads.source[0].kind == "logging" &&
      oci_sch_service_connector.secret_reads.source[0].log_sources[0].log_group_id == "_Audit" &&
      oci_sch_service_connector.secret_reads.source[0].log_sources[0].compartment_id == "ocid1.compartment.oc1..tunnel" &&
      oci_sch_service_connector.secret_reads.target[0].kind == "notifications" &&
      oci_sch_service_connector.secret_reads.target[0].topic_id == oci_ons_notification_topic.secret_reads.id
    )
    error_message = "The connector must read the tunnel compartment's _Audit log and publish to the alert topic."
  }

  assert {
    condition = (
      oci_sch_service_connector.secret_reads.tasks[0].kind == "logRule" &&
      strcontains(oci_sch_service_connector.secret_reads.tasks[0].condition, "data.eventName='GetSecretBundle'") &&
      strcontains(oci_sch_service_connector.secret_reads.tasks[0].condition, "data.eventName='GetSecretBundleByName'") &&
      strcontains(oci_sch_service_connector.secret_reads.tasks[0].condition, "data.identity.principalId!='ocid1.fnfunc.oc1..rotate'") &&
      strcontains(oci_sch_service_connector.secret_reads.tasks[0].condition, "data.identity.principalId!='ocid1.fnfunc.oc1..token'")
    )
    error_message = "The filter must match both secret bundle read events and exclude exactly the rotation and delivery functions."
  }
}

run "changes_to_the_functions_secrets_and_policies_email_the_operator" {
  command = apply

  assert {
    condition = (
      oci_sch_service_connector.changes.source[0].kind == "logging" &&
      toset([for l in oci_sch_service_connector.changes.source[0].log_sources : "${l.compartment_id}/${l.log_group_id}"]) == toset([
        "ocid1.compartment.oc1..tunnel/_Audit",
        "ocid1.compartment.oc1..delivery/_Audit",
        "ocid1.compartment.oc1..portfolio/_Audit",
        "ocid1.compartment.oc1..tunnel/${oci_logging_log_group.functions.id}",
      ]) &&
      oci_sch_service_connector.changes.target[0].kind == "notifications" &&
      oci_sch_service_connector.changes.target[0].topic_id == oci_ons_notification_topic.secret_reads.id &&
      oci_sch_service_connector.changes.compartment_id == "ocid1.compartment.oc1..tunnel"
    )
    error_message = "The change connector lives in tunnel, reads the _Audit logs of tunnel, tunnel-delivery and the parent compartment and the functions log group, and publishes to the alert topic."
  }

  assert {
    condition = alltrue([
      for name in ["UpdateFunction", "UpdateApplication", "UpdateSecret", "CreatePolicy", "UpdatePolicy", "DeletePolicy"] :
      strcontains(oci_sch_service_connector.changes.tasks[0].condition, "data.eventName='${name}'")
    ])
    error_message = "The change filter must match UpdateFunction, UpdateApplication, UpdateSecret, CreatePolicy, UpdatePolicy and DeletePolicy."
  }

  assert {
    condition     = strcontains(oci_sch_service_connector.changes.tasks[0].condition, "(data.eventName='UpdateSecret' and data.identity.principalId!='ocid1.fnfunc.oc1..rotate')")
    error_message = "UpdateSecret must exclude the rotation function, which writes each new tunnel token."
  }
}

run "failed_rotation_steps_and_foreign_connectors_email_the_operator" {
  command = apply

  assert {
    condition     = contains([for l in oci_sch_service_connector.changes.source[0].log_sources : l.log_id], oci_logging_log.invoke["rotate"].id)
    error_message = "The change connector must read the rotation function's invoke log."
  }

  assert {
    condition     = endswith(oci_sch_service_connector.changes.tasks[0].condition, " or logContent='*tunnel rotation step unsuccessful*' or logContent='*foreign tunnel connector*'")
    error_message = "The filter must match the messages the rotation function logs for a failed step and a foreign connector (FailedMessage and ForeignMessage in functions/internal/rotation)."
  }
}

run "overdue_rotations_email_the_operator" {
  command = apply

  assert {
    condition     = oci_monitoring_alarm.rotation_overdue.query == "TunnelTokenAgeHours[1h].max() > 192"
    error_message = "The overdue alarm must fire when the token is older than 8 days (the 7-day interval plus a day)."
  }

  assert {
    condition     = oci_monitoring_alarm.rotation_unmonitored.query == "TunnelTokenAgeHours[1h].groupBy(secretName).absent(3d)"
    error_message = "A second alarm must fire when the token's age stops being reported."
  }

  assert {
    condition = alltrue([
      for a in [oci_monitoring_alarm.rotation_overdue, oci_monitoring_alarm.rotation_unmonitored] :
      a.is_enabled && a.namespace == "tunnel_token" &&
      a.compartment_id == "ocid1.compartment.oc1..tunnel" &&
      a.metric_compartment_id == oci_functions_function.token.config["METRIC_COMPARTMENT_ID"] &&
      toset(a.destinations) == toset([oci_ons_notification_topic.secret_reads.id])
    ])
    error_message = "Both alarms must read the compartment the delivery function publishes to and mail the alert topic."
  }
}

run "outputs_name_what_the_cli_and_the_manifests_need" {
  command = apply

  assert {
    condition = (
      output.gateway_hostname == "mock.apigateway.us-chicago-1.oci.customer-oci.com" &&
      output.vault_id == "ocid1.vault.oc1..mock" &&
      output.function_ids.rotate == "ocid1.fnfunc.oc1..rotate" && output.function_ids.token == "ocid1.fnfunc.oc1..token" &&
      toset(keys(output.deployment_ids)) == toset(["token", "version"]) &&
      toset(keys(output.secret_ids)) == toset(["api_token", "tunnel_token"]) &&
      toset(keys(output.invoke_log_ids)) == toset(["rotate", "delivery"])
    )
    error_message = "Outputs: gateway_hostname, deployment_ids, vault_id, secret_ids, function_ids and invoke_log_ids."
  }
}

run "alert_email_must_be_an_email" {
  command = plan

  variables {
    alert_email = "not-an-email"
  }

  expect_failures = [var.alert_email]
}

run "images_must_be_pinned_by_digest" {
  command = plan

  variables {
    rotate_image = "us-chicago-1.ocir.io/ns/tunnel-rotate:latest"
  }

  expect_failures = [var.rotate_image]
}

run "cluster_egress_ip_comes_from_the_nat_gateway_lookup_not_remote_state" {
  command = apply

  assert {
    condition     = oci_functions_function.rotate.config["CLUSTER_EGRESS_IP"] == "203.0.113.10"
    error_message = "CLUSTER_EGRESS_IP must be the NAT Gateway's IP looked up in OCI, never the remote state's copy."
  }
}

run "subnet_outside_the_network_compartment_fails" {
  command = plan

  override_data {
    target = data.oci_core_subnet.functions
    values = {
      id             = "ocid1.subnet.oc1..functions"
      compartment_id = "ocid1.compartment.oc1..elsewhere"
      vcn_id         = "ocid1.vcn.oc1..main"
    }
  }

  expect_failures = [data.oci_core_subnet.functions]
}

run "nsg_outside_the_network_compartment_fails" {
  command = plan

  override_data {
    target = data.oci_core_network_security_group.tunnel_functions
    values = {
      id             = "ocid1.networksecuritygroup.oc1..functions"
      compartment_id = "ocid1.compartment.oc1..elsewhere"
      vcn_id         = "ocid1.vcn.oc1..main"
    }
  }

  expect_failures = [data.oci_core_network_security_group.tunnel_functions]
}

run "nsg_on_another_vcn_fails" {
  command = plan

  override_data {
    target = data.oci_core_network_security_group.tunnel_gateway
    values = {
      id             = "ocid1.networksecuritygroup.oc1..gateway"
      compartment_id = "ocid1.compartment.oc1..network"
      vcn_id         = "ocid1.vcn.oc1..other"
    }
  }

  expect_failures = [data.oci_core_network_security_group.tunnel_gateway]
}

run "no_single_nat_gateway_fails" {
  command = plan

  override_data {
    target = data.oci_core_nat_gateways.this
    values = {
      nat_gateways = [
        { id = "ocid1.natgateway.oc1..a", nat_ip = "203.0.113.10", vcn_id = "ocid1.vcn.oc1..main", compartment_id = "ocid1.compartment.oc1..network", state = "AVAILABLE" },
        { id = "ocid1.natgateway.oc1..b", nat_ip = "203.0.113.11", vcn_id = "ocid1.vcn.oc1..main", compartment_id = "ocid1.compartment.oc1..network", state = "AVAILABLE" },
      ]
    }
  }

  expect_failures = [data.oci_core_nat_gateways.this]
}
