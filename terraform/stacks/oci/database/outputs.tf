output "database_id" {
  description = "OCID of the database. `infra database-rotate` sets its ADMIN password and opens its access list to the laptop while it runs."
  value       = oci_database_autonomous_database.this.id
}

output "allowed_networks" {
  description = "The access list. `infra database-rotate` puts it back when it is done."
  value       = local.allowed_networks
}

output "ords_url" {
  description = "Base URL of the database's REST services, which `infra database-rotate` sends its SQL to."
  value       = one(oci_database_autonomous_database.this.connection_urls[*].ords_url)
}

output "jdbc_url" {
  description = "FinDoc's ORACLE_URL: the transaction processing service over TLS, without a wallet."
  value = one([
    for p in oci_database_autonomous_database.this.connection_strings[0].profiles : "jdbc:oracle:thin:@${p.value}"
    if p.consumer_group == "TP" && p.tls_authentication == "SERVER"
  ])
}
