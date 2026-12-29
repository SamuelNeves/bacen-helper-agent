terraform {
  required_version = ">= 1.10.0"

  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 6.0"
    }
  }
}

resource "google_container_analysis_note" "binauthz_note" {
  project = var.project_id
  name    = "${var.service_name}-ci-attestor-note"

  attestation_authority {
    hint {
      human_readable_name = "CI KMS attestor for ${var.service_name}"
    }
  }
}

resource "google_binary_authorization_attestor" "ci_attestor" {
  project     = var.project_id
  name        = "${var.service_name}-ci-attestor"
  description = "Attestor verifying CI-built, Trivy-scanned, and Cosign-signed container digests."

  attestation_authority_note {
    note_reference = google_container_analysis_note.binauthz_note.name

    dynamic "public_keys" {
      for_each = var.binauthz_public_key_pem != "" ? [1] : []
      content {
        id = var.binauthz_signing_key_version_id

        pkix_public_key {
          public_key_pem      = var.binauthz_public_key_pem
          signature_algorithm = "RSA_SIGN_PKCS1_4096_SHA512"
        }
      }
    }
  }
}

resource "google_binary_authorization_policy" "project_policy" {
  project                       = var.project_id
  description                   = "Require CI KMS Binary Authorization attestation for all Cloud Run deployments."
  global_policy_evaluation_mode = "ENABLE"

  default_admission_rule {
    evaluation_mode         = "REQUIRE_ATTESTATION"
    enforcement_mode        = "ENFORCED_BLOCK_AND_AUDIT_LOG"
    require_attestations_by = [google_binary_authorization_attestor.ci_attestor.name]
  }
}

resource "google_cloud_run_v2_service" "agent" {
  project             = var.project_id
  name                = var.service_name
  location            = var.region
  ingress             = "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER"
  deletion_protection = var.deletion_protection
  labels              = var.common_labels

  binary_authorization {
    evaluation_mode = "PROJECT_SINGLETON_POLICY_ENFORCE"
  }

  template {
    encryption_key                   = var.cmek_cloud_run_key_id
    service_account                  = var.runtime_sa_email
    max_instance_request_concurrency = var.max_concurrency
    timeout                          = "${var.request_timeout_seconds}s"
    labels                           = var.common_labels

    scaling {
      min_instance_count = var.min_instances
      max_instance_count = var.max_instances
    }

    vpc_access {
      egress = "ALL_TRAFFIC"

      network_interfaces {
        network    = var.vpc_id
        subnetwork = var.subnet_id
      }
    }

    volumes {
      name = "tmp-vol"

      empty_dir {
        medium     = "MEMORY"
        size_limit = "256Mi"
      }
    }

    containers {
      image = var.container_image

      ports {
        container_port = 8080
      }

      resources {
        limits = {
          cpu    = var.cpu_limit
          memory = var.memory_limit
        }
        cpu_idle          = false
        startup_cpu_boost = true
      }

      volume_mounts {
        name       = "tmp-vol"
        mount_path = "/tmp"
      }

      startup_probe {
        http_get {
          path = "/healthz"
          port = 8080
        }
        initial_delay_seconds = 5
        period_seconds        = 10
        timeout_seconds       = 5
        failure_threshold     = 3
      }

      liveness_probe {
        http_get {
          path = "/healthz"
          port = 8080
        }
        period_seconds    = 30
        timeout_seconds   = 5
        failure_threshold = 3
      }

      env {
        name  = "DEPLOYMENT_ENV"
        value = var.environment_name
      }

      env {
        name  = "DEPLOYMENT_TARGET"
        value = "cloud_run"
      }

      env {
        name  = "SESSION_BACKEND"
        value = "firestore"
      }

      env {
        name  = "GCP_PROJECT_ID"
        value = var.project_id
      }

      env {
        name  = "VERTEX_LOCATION"
        value = var.ai_region
      }

      env {
        name  = "MODEL_ARMOR_LOCATION"
        value = var.ai_region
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
        name  = "EGRESS_LIVE_BCB_ENABLED"
        value = "true"
      }

      env {
        name  = "BCB_API_BASE_URL"
        value = "https://www.bcb.gov.br"
      }

      env {
        name  = "HTTPS_PROXY"
        value = var.swp_proxy_url
      }

      env {
        name  = "NO_PROXY"
        value = "googleapis.com,.googleapis.com,metadata.google.internal,169.254.169.254,127.0.0.1,localhost"
      }

      env {
        name  = "CORPUS_BUCKET_NAME"
        value = var.corpus_bucket_name
      }

      env {
        name  = "RAG_CORPUS_ID"
        value = var.rag_corpus_id
      }

      env {
        name  = "OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT"
        value = "NO_CONTENT"
      }

      env {
        name  = "ADK_CAPTURE_MESSAGE_CONTENT_IN_SPANS"
        value = "false"
      }

      env {
        name  = "LOG_PROMPT_CONTENT"
        value = "false"
      }

      env {
        name  = "ENABLE_BQ_ANALYTICS"
        value = "true"
      }

      env {
        name  = "DAILY_BUDGET_USD"
        value = var.daily_budget_usd
      }

      dynamic "env" {
        for_each = var.secret_ids
        content {
          name = upper(replace("SECRET_${env.key}", "-", "_"))

          value_source {
            secret_key_ref {
              secret  = env.value
              version = "latest"
            }
          }
        }
      }
    }
  }

  dynamic "traffic" {
    for_each = var.pinned_stable_revision == "" ? [1] : []
    content {
      type    = "TRAFFIC_TARGET_ALLOCATION_TYPE_LATEST"
      percent = 100
    }
  }

  dynamic "traffic" {
    for_each = var.pinned_stable_revision != "" ? [1] : []
    content {
      type     = "TRAFFIC_TARGET_ALLOCATION_TYPE_REVISION"
      revision = var.pinned_stable_revision
      percent  = 100
    }
  }

  depends_on = [google_binary_authorization_policy.project_policy]
}

resource "google_cloud_run_v2_service_iam_member" "iap_invoker" {
  project  = var.project_id
  location = var.region
  name     = google_cloud_run_v2_service.agent.name
  role     = "roles/run.invoker"
  member   = "serviceAccount:service-${var.project_number}@gcp-sa-iap.iam.gserviceaccount.com"
}
