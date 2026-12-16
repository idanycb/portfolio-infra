# account_id, zone_id and tunnel_id come from the GitHub environment variables that
# `infra cloudflare-ci-token` sets. It looks them up with the cf CLI from cloudflare.yaml,
# so this stack never reads any state that holds the tunnel secret.

variable "account_id" {
  description = "Cloudflare account ID that owns the Access applications and policies."
  type        = string

  validation {
    condition     = can(regex("^[0-9a-f]{32}$", var.account_id))
    error_message = "account_id must be a 32-character hex Cloudflare account ID."
  }
}

variable "zone_id" {
  description = "Cloudflare zone ID the app hostnames live in."
  type        = string

  validation {
    condition     = can(regex("^[0-9a-f]{32}$", var.zone_id))
    error_message = "zone_id must be a 32-character hex Cloudflare zone ID."
  }
}

variable "tunnel_id" {
  description = "ID of the tunnel `infra cloudflare-apply` created from cloudflare.yaml. DNS records point at <tunnel_id>.cfargotunnel.com."
  type        = string

  validation {
    condition     = can(regex("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", var.tunnel_id))
    error_message = "tunnel_id must be a tunnel UUID."
  }
}
