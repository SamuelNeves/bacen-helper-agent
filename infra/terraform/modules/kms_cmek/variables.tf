variable "project_id" {
  type        = string
  description = "Target GCP project ID for KMS key rings and CMEK keys."
}

variable "project_number" {
  type        = string
  description = "Numeric GCP project number used to bind GCP service agents to CMEK keys."
}

variable "region" {
  type        = string
  description = "Primary GCP region for data, compute, and logging CMEK keys."
  default     = "southamerica-east1"
}

variable "ai_region" {
  type        = string
  description = "GCP region for Vertex AI Reasoning Engine, RAG, and Model Armor CMEK keys."
  default     = "southamerica-east1"
}

variable "name_prefix" {
  type        = string
  description = "Environment-scoped naming prefix for KMS resources."
}

variable "kms_protection_level" {
  type        = string
  description = "Cloud KMS protection level for generated keys (SOFTWARE or HSM)."
  default     = "SOFTWARE"

  validation {
    condition     = contains(["SOFTWARE", "HSM"], var.kms_protection_level)
    error_message = "kms_protection_level must be 'SOFTWARE' or 'HSM'."
  }
}

variable "common_labels" {
  type        = map(string)
  description = "Standard resource labels applied to KMS keys."
  default     = {}
}
