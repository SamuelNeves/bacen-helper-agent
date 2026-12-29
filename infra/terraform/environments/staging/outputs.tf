output "lb_ip_address" {
  description = "External static IPv4 address of the staging External Application Load Balancer."
  value       = module.network_perimeter.lb_ip_address
}

output "cloud_run_service_name" {
  description = "Staging Cloud Run v2 service name when Target A is enabled."
  value       = var.enable_cloud_run ? module.cloud_run_agent[0].service_name : ""
}

output "cloud_run_service_uri" {
  description = "Staging internal Cloud Run v2 service URI (used by direct-ingress block smoke probe)."
  value       = var.enable_cloud_run ? module.cloud_run_agent[0].service_uri : ""
}

output "binauthz_attestor_name" {
  description = "Staging Binary Authorization CI attestor resource name."
  value       = var.enable_cloud_run ? module.cloud_run_agent[0].binauthz_attestor_name : ""
}

output "artifact_registry_url" {
  description = "Staging CMEK Artifact Registry Docker repository URL."
  value       = module.data_knowledge.artifact_registry_url
}

output "model_armor_template_id" {
  description = "Staging Model Armor guardrail template resource name."
  value       = module.data_knowledge.model_armor_template_id
}

output "agent_runtime_id" {
  description = "Staging Vertex AI Reasoning Engine ID when Target B is enabled."
  value       = module.agent_runtime.reasoning_engine_id
}

output "audit_log_bucket_name" {
  description = "Staging retention-locked CMEK Cloud Logging bucket resource name."
  value       = module.observability.log_bucket_name
}

output "telemetry_dataset_id" {
  description = "Staging CMEK BigQuery telemetry dataset ID."
  value       = module.observability.telemetry_dataset_id
}
