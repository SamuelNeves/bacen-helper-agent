variable "project_id" {
  type        = string
  description = "Target GCP project ID for the production environment."
}

variable "project_number" {
  type        = string
  description = "Numeric GCP project number for the production environment."
}

variable "region" {
  type        = string
  description = "Primary GCP region for production data residency and Cloud Run deployment."
  default     = "southamerica-east1"
}

variable "ai_region" {
  type        = string
  description = "GCP region for production Vertex AI Gemini, Model Armor, and Agent Engine."
  default     = "southamerica-east1"
}

variable "domain_name" {
  type        = string
  description = "Production HTTPS domain fronted by the External Application Load Balancer."
}

variable "corpus_bucket_name" {
  type        = string
  description = "Globally unique GCS bucket name for the production BACEN regulatory corpus."
}

variable "access_logs_bucket_name" {
  type        = string
  description = "Existing central GCS bucket name receiving production bucket access logs."
}

variable "container_image" {
  type        = string
  description = "Immutable @sha256 Artifact Registry container image reference for Cloud Run."
}

variable "pinned_stable_revision" {
  type        = string
  description = "Optional prior stable revision name keeping 100% traffic before canary shifting."
  default     = ""
}

variable "github_repository_owner" {
  type        = string
  description = "GitHub organization or owner allowed to authenticate to production via WIF."
}

variable "github_repository" {
  type        = string
  description = "Full GitHub repository path (owner/repo) allowed to authenticate to production via WIF."
}

variable "access_policy_id" {
  type        = string
  description = "Organization Access Context Manager policy ID for enforced production VPC-SC."
  default     = ""
}

variable "binauthz_public_key_pem" {
  type        = string
  description = "Optional PEM PKIX public key attached to the production Binary Authorization attestor."
  default     = ""
}

variable "rag_corpus_id" {
  type        = string
  description = "Optional production Vertex AI RAG Corpus or Search datastore identifier."
  default     = ""
}

variable "kms_protection_level" {
  type        = string
  description = "Cloud KMS protection level for production CMEK keys (SOFTWARE or HSM)."
  default     = "HSM"
}

variable "enable_cloud_run" {
  type        = bool
  description = "Whether to deploy Target A (hardened Cloud Run v2)."
  default     = true
}

variable "enable_agent_runtime" {
  type        = bool
  description = "Whether to deploy Target B (managed Vertex AI Agent Engine)."
  default     = false
}

variable "enable_org_policies" {
  type        = bool
  description = "Whether to enforce project-level static SA key disable Org Policies."
  default     = true
}

variable "enable_scc_bq_export" {
  type        = bool
  description = "Whether to enable Security Command Center findings BigQuery export."
  default     = true
}

variable "notification_channels" {
  type        = list(string)
  description = "Cloud Monitoring notification channel resource names for production alerts."
  default     = []
}
