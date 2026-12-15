variable "account_id" {
  description = "Cloudflare account ID that owns the tunnel and the Access service token."
  type        = string

  validation {
    condition     = can(regex("^[0-9a-f]{32}$", var.account_id))
    error_message = "account_id must be a 32-character hex Cloudflare account ID."
  }
}

variable "zone_name" {
  description = "Cloudflare zone that app hostnames live in."
  type        = string
  default     = "danycb.com"
}
