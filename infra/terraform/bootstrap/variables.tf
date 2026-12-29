variable "project_id" {
  type        = string
  description = "Target GCP project ID for state bucket and bootstrap WIF resources."
}

variable "region" {
  type        = string
  description = "Primary GCP region for Terraform state storage and KMS key ring."
  default     = "southamerica-east1"
}

variable "environment_name" {
  type        = string
  description = "Logical environment identifier (staging or prod)."

  validation {
    condition     = contains(["staging", "prod"], var.environment_name)
    error_message = "environment_name must be either 'staging' or 'prod'."
  }
}

variable "state_bucket_name" {
  type        = string
  description = "Globally unique GCS bucket name to store Terraform remote state."
}

variable "access_logs_bucket_name" {
  type        = string
  description = "Existing centralized GCS bucket name receiving bucket access logs."
}

variable "github_repository_owner" {
  type        = string
  description = "GitHub organization or owner permitted to authenticate via WIF."
}

variable "github_repository" {
  type        = string
  description = "Full GitHub repository identifier (owner/repo) permitted to authenticate via WIF."
}

variable "github_repository_name" {
  type        = string
  description = "GitHub repository short name used for strict OIDC assertion.sub pinning."
  default     = "bacen-helper-agent"
}

variable "github_environment_name" {
  type        = string
  description = "GitHub Protected Environment name (staging or production) matched in WIF condition."

  validation {
    condition     = contains(["staging", "production"], var.github_environment_name)
    error_message = "github_environment_name must be 'staging' or 'production'."
  }
}

variable "breakglass_admin_group" {
  type        = string
  description = "Google Group email for break-glass security administrators with state bucket access."
}
