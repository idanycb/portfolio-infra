output "account_id" {
  value = var.account_id
}

output "zone_id" {
  value = data.cloudflare_zone.this.zone_id
}

output "zone_name" {
  value = var.zone_name
}

output "tunnel_id" {
  value = cloudflare_zero_trust_tunnel_cloudflared.this.id
}

output "tunnel_cname" {
  value = "${cloudflare_zero_trust_tunnel_cloudflared.this.id}.cfargotunnel.com"
}

output "tunnel_token" {
  value     = data.cloudflare_zero_trust_tunnel_cloudflared_token.this.token
  sensitive = true
}

output "smoke_service_token_id" {
  value = cloudflare_zero_trust_access_service_token.smoke.id
}

output "smoke_client_id" {
  value = cloudflare_zero_trust_access_service_token.smoke.client_id
}

output "smoke_client_secret" {
  value     = cloudflare_zero_trust_access_service_token.smoke.client_secret
  sensitive = true
}
