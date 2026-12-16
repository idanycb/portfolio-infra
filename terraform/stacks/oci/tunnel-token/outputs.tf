output "gateway_hostname" {
  description = "Hostname of the private gateway. It resolves only inside the VCN. Commit it in kubernetes/platform/cloudflared/tunnel-token-endpoint.yaml."
  value       = oci_apigateway_gateway.this.hostname
}

output "deployment_ids" {
  description = "OCIDs of the gateway deployments by route: token (/token) and version (/version). `infra cluster-keys` sets their signing keys."
  value       = { for key, d in oci_apigateway_deployment.this : key => d.id }
}

output "vault_id" {
  description = "OCID of tunnel-vault."
  value       = oci_kms_vault.this.id
}

output "secret_ids" {
  description = "OCIDs of the secrets: api_token (cloudflare-api-token) and tunnel_token (cloudflare-tunnel-token)."
  value = {
    api_token    = oci_vault_secret.api_token.id
    tunnel_token = oci_vault_secret.tunnel_token.id
  }
}

output "function_ids" {
  description = "OCIDs of the functions: rotate (tunnel-rotate) and token (tunnel-token)."
  value = {
    rotate = oci_functions_function.rotate.id
    token  = oci_functions_function.token.id
  }
}

output "invoke_log_ids" {
  description = "OCIDs of the function invoke logs by application: rotate and delivery. Read them with `oci logging-search search-logs`."
  value       = { for key, l in oci_logging_log.invoke : key => l.id }
}
