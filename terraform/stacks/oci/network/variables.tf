variable "region" {
  description = "OCI region for the network."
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

variable "enable_data_subnet" {
  description = "Create the reserved data subnet with its isolated route table and NSG."
  type        = bool
  default     = false
}

variable "enable_bastion" {
  description = "Create a managed OCI Bastion in the management subnet."
  type        = bool
  default     = false
}

variable "bastion_client_cidrs" {
  description = "Client IPv4 addresses allowed to open Bastion sessions, each as a single-host /32 (for example 203.0.113.10/32). Required when enable_bastion is true."
  type        = list(string)
  default     = []

  validation {
    condition     = !var.enable_bastion || length(var.bastion_client_cidrs) > 0
    error_message = "Set at least one bastion_client_cidrs entry when enable_bastion is true."
  }

  validation {
    condition     = length(var.bastion_client_cidrs) <= 20
    error_message = "OCI Bastion accepts at most 20 client CIDR blocks."
  }

  validation {
    condition = alltrue([
      for cidr in var.bastion_client_cidrs :
      can(cidrnetmask(cidr)) && endswith(cidr, "/32") && !startswith(cidr, "0.")
    ])
    error_message = "Each bastion_client_cidrs entry must be a single IPv4 host as /32, such as 203.0.113.10/32. Ranges and addresses in 0.0.0.0/8 are rejected."
  }
}
