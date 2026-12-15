variable "region" {
  description = "OCI region of the management VM."
  type        = string
}

variable "oci_profile" {
  description = "OCI CLI config profile holding the session token."
  type        = string
}

variable "tenancy_ocid" {
  description = "Tenancy OCID, used to list availability domains."
  type        = string

  validation {
    condition     = can(regex("^ocid1\\.tenancy\\.", var.tenancy_ocid))
    error_message = "tenancy_ocid must be a tenancy OCID."
  }
}

variable "admin_logins" {
  description = "Tailscale login names (for example you@example.com) allowed to reach the Kubernetes API and SSH to the router. Nobody else gets any access."
  type        = list(string)

  validation {
    condition     = length(var.admin_logins) > 0 && alltrue([for l in var.admin_logins : can(regex("^[^@*\\s]+@[^@*\\s]+$", l))])
    error_message = "Set at least one admin_logins entry, each a plain login name like you@example.com (no wildcards, groups or tags)."
  }
}

variable "availability_domain_number" {
  description = "1-based index of the availability domain for the VM. Always Free VM.Standard.E2.1.Micro capacity exists only in some ADs of the home region."
  type        = number
  default     = 1

  validation {
    condition     = var.availability_domain_number >= 1 && var.availability_domain_number == floor(var.availability_domain_number)
    error_message = "availability_domain_number must be a whole number of at least 1."
  }
}

variable "tailscale_auth_key" {
  description = "Single-use Tailscale auth key the router joins with on first boot. infra plan management mints one per plan (cmd/infra/tailscale.go). It stays in state and instance metadata, and is useless after it expires."
  type        = string
  sensitive   = true

  validation {
    condition     = startswith(var.tailscale_auth_key, "tskey-auth-")
    error_message = "tailscale_auth_key must be a Tailscale auth key (tskey-auth-...)."
  }
}
