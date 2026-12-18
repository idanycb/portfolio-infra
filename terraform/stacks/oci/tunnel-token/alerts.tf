# Emails alert_email when anything other than the two tunnel functions reads a secret bundle in the tunnel compartment.
# The rotation function (dynamic group tunnel-rotate-fn) is the only reader of cloudflare-api-token, and the delivery
# function reads only the tunnel token, so any other reader is a stolen credential or a policy mistake.
#
# Audit -> Connector Hub (log filter on _Audit) -> Notifications topic -> email. Audit, the Always Free connector
# allowance and 1000 free emails a month cover it.
#
# Field names (Audit schema, https://docs.oracle.com/iaas/Content/Audit/Reference/logeventreference.htm):
#   data.eventName          the API operation, GetSecretBundle or GetSecretBundleByName
#   data.identity.principalId   OCID of the caller; a function using its resource principal is its fnfunc OCID
# Filter syntax: a logRule task `condition` is a Logging query where-clause,
#   https://docs.oracle.com/iaas/Content/connector-hub/queryreference.htm and
#   https://docs.oracle.com/iaas/Content/Logging/Reference/query_language_specification.htm
# The filter lists the callers that are allowed, not the one that is not: a wrong principal field gives noisy
# alerts on every rotation, never silence.
resource "oci_ons_notification_topic" "secret_reads" {
  compartment_id = local.tunnel_compartment_id
  name           = "tunnel-secret-read-alerts"
  description    = "Unexpected reads of the tunnel Vault's secrets and changes to the tunnel's functions, secrets and policies."
  freeform_tags  = local.tags
}

# Starts PENDING: OCI emails alert_email a confirmation link, and nothing is delivered until it is clicked.
resource "oci_ons_subscription" "secret_reads_email" {
  compartment_id = local.tunnel_compartment_id
  topic_id       = oci_ons_notification_topic.secret_reads.id
  protocol       = "EMAIL"
  endpoint       = var.alert_email
  freeform_tags  = local.tags
}

locals {
  allowed_secret_readers = [oci_functions_function.rotate.id, oci_functions_function.token.id]

  secret_read_filter = join(" and ", concat(
    ["(data.eventName='GetSecretBundle' or data.eventName='GetSecretBundleByName')"],
    [for id in local.allowed_secret_readers : "data.identity.principalId!='${id}'"],
  ))
}

resource "oci_sch_service_connector" "secret_reads" {
  compartment_id = local.tunnel_compartment_id
  display_name   = "tunnel-secret-read-alert"
  description    = "Audit events of secret bundle reads in tunnel by anyone but the tunnel functions, sent to the alert topic."
  freeform_tags  = local.tags

  source {
    kind = "logging"

    log_sources {
      compartment_id = local.tunnel_compartment_id
      log_group_id   = "_Audit"
    }
  }

  tasks {
    kind      = "logRule"
    condition = local.secret_read_filter
  }

  target {
    kind                       = "notifications"
    topic_id                   = oci_ons_notification_topic.secret_reads.id
    compartment_id             = local.tunnel_compartment_id
    enable_formatted_messaging = true
  }
}

# Changes to the tunnel's moving parts, to the same topic. A change to a function or its application can swap the
# code that holds the Cloudflare tokens, a secret update can replace a token, and a policy change can widen who may
# read them. Legitimate applies of this stack and `infra functions-push` trigger it too: expect a mail then, and
# treat one you did not cause as an incident.
#
# Audit event names are the bare API operation (data.eventName, as above, e.g. UpdatePolicy). The rotation function
# updates cloudflare-tunnel-token itself (UpdateSecret) on every rotation, so it is the one allowed caller there.
# Policies all live in the parent compartment (bootstrap), so its _Audit log is read for the policy events. One
# connector reads the three _Audit logs, and its filter is one list of event names that fits each of them.
locals {
  change_event_names = ["UpdateFunction", "UpdateApplication", "CreatePolicy", "UpdatePolicy", "DeletePolicy"]

  change_audit_compartments = {
    tunnel   = local.tunnel_compartment_id
    delivery = local.delivery_compartment_id
    parent   = local.parent_compartment_id
  }

  change_filter = join(" or ", concat(
    [for name in local.change_event_names : "data.eventName='${name}'"],
    ["(data.eventName='UpdateSecret' and data.identity.principalId!='${oci_functions_function.rotate.id}')"],
  ))
}

resource "oci_sch_service_connector" "changes" {
  compartment_id = local.tunnel_compartment_id
  display_name   = "tunnel-change-alert"
  description    = "Audit events of function, application, secret and policy changes in tunnel, tunnel-delivery and the parent compartment, sent to the alert topic."
  freeform_tags  = local.tags

  source {
    kind = "logging"

    dynamic "log_sources" {
      for_each = local.change_audit_compartments

      content {
        compartment_id = log_sources.value
        log_group_id   = "_Audit"
      }
    }
  }

  tasks {
    kind      = "logRule"
    condition = local.change_filter
  }

  target {
    kind                       = "notifications"
    topic_id                   = oci_ons_notification_topic.secret_reads.id
    compartment_id             = local.tunnel_compartment_id
    enable_formatted_messaging = true
  }
}
