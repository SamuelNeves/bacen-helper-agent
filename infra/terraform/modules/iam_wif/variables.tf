variable "project_id" {
  type        = string
  description = "Target GCP project ID for service accounts, WIF, and org policies."
}

variable "environment_name" {
  type        = string
  description = "Logical environment identifier (staging or prod)."

  validation {
    condition     = contains(["staging", "prod"], var.environment_name)
    error_message = "environment_name must be 'staging' or 'prod'."
  }
}

variable "name_prefix" {
  type        = string
  description = "Environment-scoped naming prefix for IAM and WIF resources."
}

variable "github_repository_owner" {
  type        = string
  description = "GitHub organization or owner allowed in WIF attribute_condition."
}

variable "github_repository" {
  type        = string
  description = "Full GitHub repository path (owner/repo) allowed in WIF attribute_condition."
}

variable "github_repository_name" {
  type        = string
  description = "GitHub repository short name used for strict OIDC assertion.sub pinning."
  default     = "bacen-helper-agent"
}

variable "github_environment_name" {
  type        = string
  description = "GitHub Protected Environment name (staging or production) enforced in WIF condition."

  validation {
    condition     = contains(["staging", "production"], var.github_environment_name)
    error_message = "github_environment_name must be 'staging' or 'production'."
  }
}

variable "enable_org_policies" {
  type        = bool
  description = "Whether to manage project-level Org Policy constraints disabling static SA keys."
  default     = true
}
