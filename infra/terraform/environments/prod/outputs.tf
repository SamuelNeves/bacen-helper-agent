output "lb_ip_address" {
  description = "External static IPv4 address of the production External Application Load Balancer."
  value       = module.network_perimeter.lb_ip_address
}

output "cloud_run_service_name" {
  description = "Production Cloud Run v2 service name when Target A is enabled."
  value       = var.enable_cloud_run ? module.cloud_run_agent[0].service_name : ""
}

output "cloud_run_service_uri" {
  description = "Production internal Cloud Run v2 service URI (blocked to public internet via ILB ingress)."
  value       = var.enable_cloud_run ? module.cloud_run_agent[0].service_uri : ""
}

output "binauthz_attestor_name" {
  description = "Production Binary Authorization CI attestor resource name."
  value       = var.enable_cloud_run ? module.cloud_run_agent[0].binauthz_attestor_name : ""
}

output "artifact_registry_url" {
  description = "Production CMEK Artifact Registry Docker repository URL."
  value       = module.data_knowledge.artifact_registry_url
}

output "model_armor_template_id" {
  description = "Production Model Armor guardrail template resource name."
  value       = module.data_knowledge.model_armor_template_id
}

output "agent_runtime_id" {
  description = "Production Vertex AI Reasoning Engine ID when Target B is enabled."
  value       = module.agent_runtime.reasoning_engine_id
}

output "audit_log_bucket_name" {
  description = "Production 5-year retention-locked CMEK Cloud Logging bucket resource name."
  value       = module.observability.log_bucket_name
}

output "telemetry_dataset_id" {
  description = "Production CMEK BigQuery telemetry dataset ID."
  value       = module.observability.telemetry_dataset_id
}
