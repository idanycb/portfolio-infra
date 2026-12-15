# Credentials for scripts/smoke. The script creates and deletes its own temporary
# DNS record and Access application through the API.
resource "cloudflare_zero_trust_access_service_token" "smoke" {
  account_id = var.account_id
  name       = "portfolio-smoke"
}
