output "log_bucket_name" {
  description = "Fully qualified resource name of the retention-locked CMEK Cloud Logging bucket."
  value       = google_logging_project_bucket_config.audit_bucket.name
}

output "telemetry_dataset_id" {
  description = "Resource ID of the CMEK-encrypted BigQuery telemetry and audit dataset."
  value       = google_bigquery_dataset.telemetry.id
}

output "slo_alert_policy_ids" {
  description = "Map of SLO alert policy keys to Cloud Monitoring alert policy resource IDs."
  value = {
    cloud_run_5xx         = google_monitoring_alert_policy.cloud_run_5xx_slo.id
    cloud_run_p95_latency = google_monitoring_alert_policy.cloud_run_p95_latency_slo.id
    model_armor_guardrail = google_monitoring_alert_policy.model_armor_guardrail_alerts.id
  }
}
