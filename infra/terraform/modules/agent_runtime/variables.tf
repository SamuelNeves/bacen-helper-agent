variable "project_id" {
  type        = string
  description = "Target GCP project ID for Vertex AI Agent Engine (Target B)."
}

variable "ai_region" {
  type        = string
  description = "GCP region where Vertex AI Reasoning Engine is provisioned."
  default     = "southamerica-east1"
}

variable "environment_name" {
  type        = string
  description = "Logical environment identifier (staging or prod)."
}

variable "name_prefix" {
  type        = string
  description = "Environment-scoped naming prefix for Agent Engine resources."
}

variable "enable_agent_runtime" {
  type        = bool
  description = "Whether to provision the managed Vertex AI Agent Engine runtime (Target B)."
  default     = false
}

variable "cmek_vertex_ai_key_id" {
  type        = string
  description = "Cloud KMS CMEK key ID encrypting the Vertex AI Reasoning Engine."
}

variable "model_armor_template_id" {
  type        = string
  description = "Model Armor guardrail template resource name attached to the agent runtime."
}

variable "corpus_bucket_name" {
  type        = string
  description = "GCS bucket name granted read-only objectViewer access to the SPIFFE Agent Identity."
}

variable "pickle_object_gcs_uri" {
  type        = string
  description = "GCS URI of the serialized ADK agent package for Vertex AI Reasoning Engine."
  default     = ""
}

variable "requirements_gcs_uri" {
  type        = string
  description = "GCS URI of the pinned requirements.txt artifact for Vertex AI Reasoning Engine."
  default     = ""
}

variable "dependency_files_gcs_uri" {
  type        = string
  description = "GCS URI of the packaged source tarball for Vertex AI Reasoning Engine."
  default     = ""
}

variable "min_instances" {
  type        = number
  description = "Minimum Vertex AI Agent Engine runtime instances."
  default     = 0
}

variable "max_instances" {
  type        = number
  description = "Maximum Vertex AI Agent Engine runtime instances."
  default     = 5
}
