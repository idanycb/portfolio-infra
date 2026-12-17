# Resource Manager fills tenancy_ocid and region in automatically.
variable "tenancy_ocid" {
  description = "Tenancy OCID."
  type        = string
}

variable "region" {
  description = "Region for the stack. Must be the tenancy's home region, because IAM writes go there."
  type        = string
}

variable "parent_compartment_name" {
  description = "Name of the top-level compartment created under the tenancy root."
  type        = string
  default     = "portfolio"
}

variable "group_name" {
  description = "IAM group for the Terraform identities."
  type        = string
  default     = "terraform-runners"
}

variable "terraform_local_user_name" {
  description = "Name of the human user that runs the downstream stacks locally."
  type        = string
  default     = "terraform-local"
}

variable "terraform_local_email" {
  description = "Email for terraform-local's activation link. Use an address you read, ideally not the administrator's (a +alias works). Set it in terraform.tfvars.json, which git ignores."
  type        = string

  validation {
    condition     = can(regex("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$", var.terraform_local_email))
    error_message = "terraform_local_email must be an email address."
  }
}

variable "budget_alert_email" {
  description = "Email that receives the budget alert when spend in the tenancy reaches budget_alert_usd. Set it in terraform.tfvars.json, which git ignores."
  type        = string

  validation {
    condition     = can(regex("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$", var.budget_alert_email))
    error_message = "budget_alert_email must be an email address."
  }
}

variable "budget_alert_usd" {
  description = "Actual monthly spend, in the tenancy's currency, that triggers the budget alert."
  type        = number
  default     = 1

  validation {
    condition     = var.budget_alert_usd > 0
    error_message = "budget_alert_usd must be greater than 0."
  }
}

variable "github_repository_id" {
  description = "Numeric ID of the GitHub repository allowed to run CI (gh api repos/OWNER/REPO --jq .id). It survives renames, unlike the name."
  type        = string

  validation {
    condition     = can(regex("^[0-9]+$", var.github_repository_id))
    error_message = "github_repository_id must be the numeric repository ID, not owner/name."
  }
}

variable "github_environment" {
  description = "GitHub deployment environment whose jobs get CI access. Must match the workflow's environment."
  type        = string
  default     = "production"

  validation {
    condition     = can(regex("^[A-Za-z0-9_.-]+$", var.github_environment))
    error_message = "github_environment may only contain letters, digits, '.', '_' and '-'."
  }
}

variable "github_branch" {
  description = "Branch CI must run from. Policies check the token's ref against refs/heads/<this>."
  type        = string
  default     = "main"
}

variable "state_bucket_name" {
  description = "Object Storage bucket holding Terraform state for the downstream stacks."
  type        = string
  default     = "tf-state"
}

variable "local_state_bucket_name" {
  description = "Object Storage bucket holding state for the stacks applied only from the laptop (localOnlyStacks in tooling/infra/stacks.go). CI has no access to it. Must match localStateBucket there."
  type        = string
  default     = "tf-state-local"
}

variable "ci_runs_bucket_name" {
  description = "Object Storage bucket holding the full Terraform output of CI runs. Must match runsBucket in tooling/infra/stacks.go."
  type        = string
  default     = "ci-runs"
}

variable "ci_runs_retention_days" {
  description = "Days before CI run logs are deleted."
  type        = number
  default     = 30

  validation {
    condition     = var.ci_runs_retention_days >= 1 && floor(var.ci_runs_retention_days) == var.ci_runs_retention_days
    error_message = "ci_runs_retention_days must be a whole number of at least 1."
  }
}

variable "freeform_tags" {
  description = "Freeform tags applied to everything this stack creates."
  type        = map(string)
  default = {
    "project"     = "portfolio"
    "environment" = "shared"
    "managed-by"  = "terraform"
    "stack"       = "bootstrap"
  }
}
