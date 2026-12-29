# CI's OCI statements stay read-only, offline: the oci provider is mocked, so no credentials, state or cloud calls.
# Resource Manager runs Terraform 1.5, which ignores this directory.
#
# Run:  .claude/skills/verify-terraform/scripts/verify.sh offline bootstrap/oci

mock_provider "oci" {
  override_data {
    target = data.oci_identity_domains.default
    values = { domains = [{ url = "https://idcs-mock.identity.oraclecloud.com:443" }] }
  }

  # The policies module reads the realm out of the tenancy OCID.
  override_data {
    target = module.policies.data.oci_identity_tenancy.this
    values = { id = "ocid1.tenancy.oc1..mock" }
  }
}

variables {
  tenancy_ocid          = "ocid1.tenancy.oc1..mock"
  region                = "us-chicago-1"
  terraform_local_email = "terraform@example.com"
  budget_alert_email    = "budget@example.com"
  github_repository_id  = "42"
}

run "ci_is_read_only" {
  command = plan

  # `use` is allowed only for the NSG read permissions that no lower verb covers.
  assert {
    condition = alltrue([
      for s in local.ci_statements :
      can(regex("^Allow any-user to (inspect|read) [a-z-]+ in compartment ", s)) ||
      can(regex("^Allow any-user to use network-security-groups in compartment network where all { .*, request\\.permission = 'NETWORK_SECURITY_GROUP_(INSPECT|READ|LIST_SECURITY_RULES)' }$", s))
    ])
    error_message = "CI may only inspect and read, plus the NSG read permissions that need `use`."
  }

  assert {
    condition = alltrue([
      for s in local.ci_statements :
      startswith(s, "Allow any-user to inspect autonomous-databases in compartment app ") if strcontains(s, "autonomous-database")
    ])
    error_message = "CI may only inspect the database: `read` would let it download a wallet."
  }

  # `any-user` without these conditions would open the grant to every principal in the tenancy.
  assert {
    condition = alltrue([
      for s in local.ci_statements :
      strcontains(s, " where all { request.principal.type = 'identityfederateddomainapp', request.principal.ext_environment = 'maintenance', request.principal.ext_ref = 'refs/heads/main', request.principal.ext_repository_id = '42'")
    ])
    error_message = "Every CI statement must be limited to this repository, environment and branch."
  }

  # tf-state-local, which holds credentials, is in the same compartment.
  assert {
    condition = alltrue([
      for s in local.ci_statements : strcontains(s, ", target.bucket.name = 'tf-state'") if strcontains(s, " in compartment terraform ")
    ])
    error_message = "CI may only reach the tf-state bucket in the terraform compartment."
  }
}
