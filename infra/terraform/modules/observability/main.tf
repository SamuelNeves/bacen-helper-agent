terraform {
  required_version = ">= 1.10.0"

  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 7.0"
    }
  }
}

locals {
  audited_services = toset([
    "aiplatform.googleapis.com",
    "artifactregistry.googleapis.com",
    "bigquery.googleapis.com",
    "cloudkms.googleapis.com",
    "firestore.googleapis.com",
    "iam.googleapis.com",
    "modelarmor.googleapis.com",
    "run.googleapis.com",
    "secretmanager.googleapis.com",
    "storage.googleapis.com",
  ])
}

resource "google_project_iam_audit_config" "security_audit_logs" {
  for_each = local.audited_services

  project = var.project_id
  service = each.value

  audit_log_config {
    log_type = "ADMIN_READ"
  }

  audit_log_config {
    log_type = "DATA_READ"
  }

  audit_log_config {
    log_type = "DATA_WRITE"
  }
}

resource "google_logging_project_bucket_config" "audit_bucket" {
  project        = var.project_id
  location       = var.region
  bucket_id      = "${var.name_prefix}-audit-logs"
  description    = "Tamper-evident CMEK-encrypted Cloud Audit Log bucket (BACEN retention compliance)."
  retention_days = var.audit_log_retention_days
  locked         = true

  cmek_settings {
    kms_key_name = var.cmek_logging_key_id
  }
}

resource "google_bigquery_dataset" "telemetry" {
  project                    = var.project_id
  dataset_id                 = replace("${var.name_prefix}_telemetry", "-", "_")
  friendly_name              = "${var.name_prefix} Telemetry and Audit Analytics"
  description                = "CMEK-encrypted BigQuery dataset for audit logs, OTel telemetry, and SCC exports."
  location                   = var.region
  delete_contents_on_destroy = false
  labels                     = var.common_labels

  default_encryption_configuration {
    kms_key_name = var.cmek_bigquery_key_id
  }

  access {
    role          = "OWNER"
    user_by_email = var.deployer_sa_email
  }

  access {
    role          = "WRITER"
    user_by_email = var.runtime_sa_email
  }
}

resource "google_logging_project_sink" "audit_bucket_sink" {
  project                = var.project_id
  name                   = "${var.name_prefix}-audit-bucket-sink"
  destination            = "logging.googleapis.com/${google_logging_project_bucket_config.audit_bucket.name}"
  filter                 = "logName:\"cloudaudit.googleapis.com\" OR resource.type=\"cloud_run_revision\""
  unique_writer_identity = true
}

resource "google_logging_project_sink" "telemetry_bq_sink" {
  project                = var.project_id
  name                   = "${var.name_prefix}-telemetry-bq-sink"
  destination            = "bigquery.googleapis.com/projects/${var.project_id}/datasets/${google_bigquery_dataset.telemetry.dataset_id}"
  filter                 = "logName:\"cloudaudit.googleapis.com\" OR jsonPayload.event_type=\"bacen_advisory_audit\""
  unique_writer_identity = true

  bigquery_options {
    use_partitioned_tables = true
  }
}

resource "google_bigquery_dataset_iam_member" "sink_bq_writer" {
  project    = var.project_id
  dataset_id = google_bigquery_dataset.telemetry.dataset_id
  role       = "roles/bigquery.dataEditor"
  member     = google_logging_project_sink.telemetry_bq_sink.writer_identity
}

resource "google_scc_project_scc_big_query_export" "scc_export" {
  count = var.enable_scc_bq_export ? 1 : 0

  project             = var.project_id
  big_query_export_id = "${var.name_prefix}-scc-export"
  description         = "Continuous export of active Security Command Center findings to CMEK BigQuery."
  dataset             = google_bigquery_dataset.telemetry.id
  filter              = "state=\"ACTIVE\""
}

resource "google_logging_metric" "model_armor_fail_closed" {
  project     = var.project_id
  name        = "${var.name_prefix}_model_armor_fail_closed"
  description = "Counts Model Armor fail-closed errors or high-severity prompt-injection blocks."
  filter      = "resource.type=\"cloud_run_revision\" AND resource.labels.service_name=\"${var.cloud_run_service_name}\" AND (jsonPayload.event=\"model_armor_fail_closed\" OR jsonPayload.event=\"model_armor_block\")"

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
  }
}

resource "google_monitoring_alert_policy" "cloud_run_5xx_slo" {
  project               = var.project_id
  display_name          = "${var.name_prefix}: Cloud Run 5xx Error Spike"
  combiner              = "OR"
  notification_channels = var.notification_channels

  conditions {
    display_name = "Cloud Run 5xx responses elevated"

    condition_threshold {
      filter          = "resource.type=\"cloud_run_revision\" AND resource.labels.service_name=\"${var.cloud_run_service_name}\" AND metric.type=\"run.googleapis.com/request_count\" AND metric.labels.response_code_class=\"5xx\""
      duration        = "180s"
      comparison      = "COMPARISON_GT"
      threshold_value = 5

      aggregations {
        alignment_period   = "60s"
        per_series_aligner = "ALIGN_RATE"
      }
    }
  }
}

resource "google_monitoring_alert_policy" "cloud_run_p95_latency_slo" {
  project               = var.project_id
  display_name          = "${var.name_prefix}: Cloud Run P95 Latency > 8000ms"
  combiner              = "OR"
  notification_channels = var.notification_channels

  conditions {
    display_name = "Cloud Run P95 latency exceeds 8000ms"

    condition_threshold {
      filter          = "resource.type=\"cloud_run_revision\" AND resource.labels.service_name=\"${var.cloud_run_service_name}\" AND metric.type=\"run.googleapis.com/request_latencies\""
      duration        = "180s"
      comparison      = "COMPARISON_GT"
      threshold_value = 8000

      aggregations {
        alignment_period     = "60s"
        per_series_aligner   = "ALIGN_PERCENTILE_95"
        cross_series_reducer = "REDUCE_MEAN"
      }
    }
  }
}

resource "google_monitoring_alert_policy" "model_armor_guardrail_alerts" {
  project               = var.project_id
  display_name          = "${var.name_prefix}: Model Armor Fail-Closed / Block Surge"
  combiner              = "OR"
  notification_channels = var.notification_channels

  conditions {
    display_name = "Model Armor fail-closed or block count spike"

    condition_threshold {
      filter          = "resource.type=\"cloud_run_revision\" AND metric.type=\"logging.googleapis.com/user/${google_logging_metric.model_armor_fail_closed.name}\""
      duration        = "60s"
      comparison      = "COMPARISON_GT"
      threshold_value = 10

      aggregations {
        alignment_period   = "60s"
        per_series_aligner = "ALIGN_SUM"
      }
    }
  }
}
