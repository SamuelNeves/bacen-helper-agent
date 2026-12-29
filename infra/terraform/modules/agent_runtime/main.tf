terraform {
  required_version = ">= 1.10.0"

  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 7.0"
    }
    google-beta = {
      source  = "hashicorp/google-beta"
      version = "~> 7.0"
    }
  }
}

locals {
  agent_identity_roles = toset([
    "roles/aiplatform.user",
    "roles/modelarmor.user",
    "roles/logging.logWriter",
    "roles/cloudtrace.agent",
    "roles/monitoring.metricWriter",
  ])
}

resource "google_vertex_ai_reasoning_engine" "bacen_agent" {
  provider = google-beta
  count    = var.enable_agent_runtime ? 1 : 0

  project      = var.project_id
  region       = var.ai_region
  display_name = "${var.name_prefix}-agent-runtime"
  description  = "Managed Vertex AI Agent Engine runtime with SPIFFE AGENT_IDENTITY and CMEK."

  encryption_spec {
    kms_key_name = var.cmek_vertex_ai_key_id
  }

  spec {
    agent_framework = "google-adk"
    identity_type   = "AGENT_IDENTITY"

    package_spec {
      dependency_files_gcs_uri = var.dependency_files_gcs_uri
      pickle_object_gcs_uri    = var.pickle_object_gcs_uri
      python_version           = "3.12"
      requirements_gcs_uri     = var.requirements_gcs_uri
    }

    deployment_spec {
      min_instances = var.min_instances
      max_instances = var.max_instances

      env {
        name  = "DEPLOYMENT_ENV"
        value = var.environment_name
      }

      env {
        name  = "DEPLOYMENT_TARGET"
        value = "agent_runtime"
      }

      env {
        name  = "MODEL_ARMOR_TEMPLATE_ID"
        value = var.model_armor_template_id
      }

      env {
        name  = "MODEL_ARMOR_FAILURE_MODE"
        value = "fail_closed"
      }

      env {
        name  = "BCB_API_BASE_URL"
        value = "https://www.bcb.gov.br"
      }

      env {
        name  = "LOG_PROMPT_CONTENT"
        value = "false"
      }
    }
  }
}

resource "google_project_iam_member" "agent_identity_roles" {
  for_each = var.enable_agent_runtime ? local.agent_identity_roles : toset([])

  project = var.project_id
  role    = each.value
  member  = "principal://${google_vertex_ai_reasoning_engine.bacen_agent[0].spec[0].effective_identity}"
}

resource "google_storage_bucket_iam_member" "agent_corpus_viewer" {
  count = var.enable_agent_runtime ? 1 : 0

  bucket = var.corpus_bucket_name
  role   = "roles/storage.objectViewer"
  member = "principal://${google_vertex_ai_reasoning_engine.bacen_agent[0].spec[0].effective_identity}"
}
