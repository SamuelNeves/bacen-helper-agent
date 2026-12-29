variable "project_id" {
  type        = string
  description = "Target GCP project ID for audit logs, telemetry BigQuery, SCC export, and SLO alerts."
}

variable "region" {
  type        = string
  description = "Primary GCP region for Cloud Logging bucket and BigQuery telemetry dataset."
  default     = "southamerica-east1"
}

variable "name_prefix" {
  type        = string
  description = "Environment-scoped naming prefix for observability resources."
}

variable "cmek_logging_key_id" {
  type        = string
  description = "Cloud KMS CMEK key ID encrypting the retention-locked Cloud Logging bucket."
}

variable "cmek_bigquery_key_id" {
  type        = string
  description = "Cloud KMS CMEK key ID encrypting the BigQuery telemetry and audit dataset."
}

variable "deployer_sa_email" {
  type        = string
  description = "CI deployer service account email granted BigQuery dataset OWNER role."
}

variable "runtime_sa_email" {
  type        = string
  description = "Runtime service account email granted BigQuery dataset WRITER role."
}

variable "cloud_run_service_name" {
  type        = string
  description = "Cloud Run v2 service name monitored by SLO alert policies."
}

variable "audit_log_retention_days" {
  type        = number
  description = "Retention lock duration in days for Cloud Logging bucket (365 staging, 1825 prod)."
  default     = 365

  validation {
    condition     = var.audit_log_retention_days >= 365
    error_message = "audit_log_retention_days must be at least 365 days."
  }
}

variable "enable_scc_bq_export" {
  type        = bool
  description = "Whether to enable Security Command Center findings continuous BigQuery export."
  default     = true
}

variable "notification_channels" {
  type        = list(string)
  description = "Optional list of Cloud Monitoring notification channel resource names."
  default     = []
}

variable "common_labels" {
  type        = map(string)
  description = "Standard resource labels applied to BigQuery and monitoring resources."
  default     = {}
}
