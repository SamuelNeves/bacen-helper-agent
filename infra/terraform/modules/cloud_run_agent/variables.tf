variable "project_id" {
  type        = string
  description = "Target GCP project ID for Cloud Run v2 and Binary Authorization."
}

variable "project_number" {
  type        = string
  description = "Numeric GCP project number used to bind the IAP Service Agent as Cloud Run invoker."
}

variable "region" {
  type        = string
  description = "GCP region where the Cloud Run v2 service is deployed."
  default     = "southamerica-east1"
}

variable "ai_region" {
  type        = string
  description = "GCP region for Vertex AI and Model Armor API calls."
  default     = "southamerica-east1"
}

variable "environment_name" {
  type        = string
  description = "Logical environment identifier (staging or prod)."
}

variable "service_name" {
  type        = string
  description = "Cloud Run v2 service name matching the Serverless NEG backend."
}

variable "container_image" {
  type        = string
  description = "Immutable Artifact Registry container image reference pinned by @sha256 digest."

  validation {
    condition     = can(regex("@sha256:[0-9a-f]{64}$", var.container_image))
    error_message = "container_image must be an immutable digest reference ending in @sha256:<64-hex>."
  }
}

variable "runtime_sa_email" {
  type        = string
  description = "Least-privilege service account email assigned to Cloud Run revisions."
}

variable "cmek_cloud_run_key_id" {
  type        = string
  description = "Cloud KMS CMEK key ID encrypting the Cloud Run revision."
}

variable "binauthz_signing_key_version_id" {
  type        = string
  description = "KMS asymmetric crypto key version ID used by the Binary Authorization attestor."
}

variable "binauthz_public_key_pem" {
  type        = string
  description = "Optional PEM-encoded PKIX public key exported from the BinAuthz KMS signing key."
  default     = ""
}

variable "vpc_id" {
  type        = string
  description = "VPC network resource ID for Cloud Run Direct VPC Egress."
}

variable "subnet_id" {
  type        = string
  description = "Subnetwork resource ID for Cloud Run Direct VPC Egress."
}

variable "swp_proxy_url" {
  type        = string
  description = "Internal Secure Web Proxy HTTPS URL enforcing www.bcb.gov.br egress."
}

variable "serverless_neg_id" {
  type        = string
  description = "Serverless NEG resource ID from network_perimeter fronting this service."
}

variable "model_armor_template_id" {
  type        = string
  description = "Model Armor template resource name passed to the application runtime."
}

variable "corpus_bucket_name" {
  type        = string
  description = "GCS bucket name holding the BACEN regulatory corpus."
}

variable "rag_corpus_id" {
  type        = string
  description = "Optional Vertex AI RAG Corpus or Search datastore identifier."
  default     = ""
}

variable "secret_ids" {
  type        = map(string)
  description = "Map of environment variable key suffixes to Secret Manager secret IDs."
  default     = {}
}

variable "min_instances" {
  type        = number
  description = "Minimum warm Cloud Run instances."
  default     = 0
}

variable "max_instances" {
  type        = number
  description = "Maximum Cloud Run instances (wallet-exhaustion and DoS cap)."
  default     = 10
}

variable "max_concurrency" {
  type        = number
  description = "Maximum concurrent requests per Cloud Run container instance."
  default     = 40
}

variable "cpu_limit" {
  type        = string
  description = "CPU limit allocated to each Cloud Run container instance."
  default     = "2"
}

variable "memory_limit" {
  type        = string
  description = "Memory limit allocated to each Cloud Run container instance."
  default     = "2Gi"
}

variable "request_timeout_seconds" {
  type        = number
  description = "Maximum Cloud Run HTTP request timeout in seconds."
  default     = 120
}

variable "deletion_protection" {
  type        = bool
  description = "Whether deletion protection is enabled on the Cloud Run v2 service."
  default     = true
}

variable "pinned_stable_revision" {
  type        = string
  description = "Optional prior stable revision name to retain 100% traffic during canary deployment."
  default     = ""
}

variable "daily_budget_usd" {
  type        = string
  description = "Application-level soft daily LLM spend budget in USD."
  default     = "50.0"
}

variable "common_labels" {
  type        = map(string)
  description = "Standard resource labels applied to Cloud Run."
  default     = {}
}
