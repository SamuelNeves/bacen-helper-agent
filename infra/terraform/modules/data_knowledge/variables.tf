variable "project_id" {
  type        = string
  description = "Target GCP project ID for storage, Artifact Registry, Firestore, Secret Manager, and Model Armor."
}

variable "region" {
  type        = string
  description = "Primary GCP region for GCS, Artifact Registry, Firestore, and Secret Manager replicas."
  default     = "southamerica-east1"
}

variable "ai_region" {
  type        = string
  description = "GCP region for Model Armor template deployment."
  default     = "southamerica-east1"
}

variable "environment_name" {
  type        = string
  description = "Logical environment identifier (staging or prod)."
}

variable "name_prefix" {
  type        = string
  description = "Environment-scoped naming prefix for data and knowledge resources."
}

variable "corpus_bucket_name" {
  type        = string
  description = "Globally unique GCS bucket name holding the BACEN regulatory corpus."
}

variable "access_logs_bucket_name" {
  type        = string
  description = "Existing GCS bucket name collecting access logs for the regulatory corpus bucket."
}

variable "firestore_database_name" {
  type        = string
  description = "Firestore Native database identifier storing advisory session state."
  default     = "(default)"
}

variable "cmek_storage_key_id" {
  type        = string
  description = "Cloud KMS CMEK key ID encrypting the GCS regulatory corpus bucket."
}

variable "cmek_artifact_registry_key_id" {
  type        = string
  description = "Cloud KMS CMEK key ID encrypting the Artifact Registry Docker repository."
}

variable "cmek_database_key_id" {
  type        = string
  description = "Cloud KMS CMEK key ID encrypting the Firestore Native database."
}

variable "cmek_secret_manager_key_id" {
  type        = string
  description = "Cloud KMS CMEK key ID encrypting Secret Manager user-managed replicas."
}

variable "runtime_sa_email" {
  type        = string
  description = "Email of the runtime service account granted read-only corpus and secret access."
}

variable "deployer_sa_email" {
  type        = string
  description = "Email of the CI deployer service account granted Artifact Registry writer access."
}

variable "secret_names" {
  type        = list(string)
  description = "List of logical Secret Manager secret suffixes created without inline payloads."
  default     = ["session-hmac-key"]
}

variable "common_labels" {
  type        = map(string)
  description = "Standard resource labels applied to data and knowledge resources."
  default     = {}
}
