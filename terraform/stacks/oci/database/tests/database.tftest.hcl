mock_provider "oci" {
  override_resource {
    target          = oci_database_autonomous_database.this
    override_during = plan
    values = {
      id              = "ocid1.autonomousdatabase.oc1..mock"
      connection_urls = [{ ords_url = "https://mock.adb.us-chicago-1.oraclecloudapps.com/ords/" }]
      connection_strings = [{
        profiles = [
          { consumer_group = "HIGH", tls_authentication = "SERVER", value = "(high-tls)" },
          { consumer_group = "TP", tls_authentication = "MUTUAL", value = "(tp-mtls)" },
          { consumer_group = "TP", tls_authentication = "SERVER", value = "(tp-tls)" },
          { consumer_group = "TPURGENT", tls_authentication = "SERVER", value = "(tpurgent-tls)" },
        ]
      }]
    }
  }
}

mock_provider "random" {}

override_data {
  target = data.terraform_remote_state.network
  values = {
    outputs = {
      compartment_ids = { network = "ocid1.compartment.oc1..network", app = "ocid1.compartment.oc1..app" }
      vcn_id          = "ocid1.vcn.oc1..mock"
      subnet_cidrs    = { pods = "10.10.32.0/19" }
    }
  }
}

variables {
  region       = "us-chicago-1"
  oci_profile  = "MOCK"
  tenancy_ocid = "ocid1.tenancy.oc1..mock"
}

run "free_and_closed_to_everyone_but_the_pods" {
  command = plan

  assert {
    condition     = oci_database_autonomous_database.this.is_free_tier && !oci_database_autonomous_database.this.is_auto_scaling_enabled
    error_message = "The database must be Always Free and must not scale."
  }

  assert {
    condition     = tolist(oci_database_autonomous_database.this.whitelisted_ips) == tolist(["ocid1.vcn.oc1..mock;10.10.32.0/19"])
    error_message = "Only the pods subnet may reach the database."
  }

  assert {
    condition     = !oci_database_autonomous_database.this.is_mtls_connection_required && oci_database_autonomous_database.this.db_version == "26ai"
    error_message = "The backend connects to a 26ai database over TLS without a wallet."
  }
}

run "jdbc_url_is_the_walletless_tp_service" {
  command = plan

  assert {
    condition     = output.jdbc_url == "jdbc:oracle:thin:@(tp-tls)"
    error_message = "jdbc_url must be the TP service with server TLS, not ${output.jdbc_url}."
  }

  assert {
    condition     = output.ords_url == "https://mock.adb.us-chicago-1.oraclecloudapps.com/ords/"
    error_message = "ords_url must come from the database."
  }
}
