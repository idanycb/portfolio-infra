variable "region" {
  description = "OCI region of the tunnel token Vault, functions and gateway."
  type        = string
}

variable "oci_profile" {
  description = "OCI CLI config profile holding the session token."
  type        = string
}

variable "tenancy_ocid" {
  description = "Tenancy OCID, used to find the bootstrap compartments by name."
  type        = string

  validation {
    condition     = can(regex("^ocid1\\.tenancy\\.", var.tenancy_ocid))
    error_message = "tenancy_ocid must be a tenancy OCID."
  }
}

variable "cluster_issuer" {
  description = "The cluster's service-account issuer, the `iss` of its tokens (`kubectl get --raw /.well-known/openid-configuration`). `infra cluster-keys` sets the same value on the gateway."
  type        = string

  validation {
    condition     = can(regex("^https://[^\\s]+$", var.cluster_issuer))
    error_message = "cluster_issuer must be an https URL, for example https://kubernetes.default.svc.cluster.local."
  }
}

variable "rotate_image" {
  description = "Full OCIR reference of the rotation function image as repo:tag@sha256:digest, as `infra functions-push` prints it."
  type        = string

  validation {
    condition     = can(regex("^[^@]+:[^:@/]+@sha256:[0-9a-f]{64}$", var.rotate_image))
    error_message = "rotate_image must be <repo>:<tag>@sha256:<digest>. Run infra functions-push and paste the reference it prints."
  }
}

variable "token_image" {
  description = "Full OCIR reference of the delivery function image as repo:tag@sha256:digest, as `infra functions-push` prints it."
  type        = string

  validation {
    condition     = can(regex("^[^@]+:[^:@/]+@sha256:[0-9a-f]{64}$", var.token_image))
    error_message = "token_image must be <repo>:<tag>@sha256:<digest>. Run infra functions-push and paste the reference it prints."
  }
}

variable "alert_email" {
  description = "Email that receives the alert when anything but the tunnel functions reads a secret in the tunnel Vault. OCI sends a confirmation link first. Set it in terraform.tfvars.json, which git ignores."
  type        = string

  validation {
    condition     = can(regex("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$", var.alert_email))
    error_message = "alert_email must be an email address."
  }
}
