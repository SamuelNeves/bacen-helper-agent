output "service_name" {
  description = "Name of the hardened Cloud Run v2 service."
  value       = google_cloud_run_v2_service.agent.name
}

output "service_uri" {
  description = "Internal Cloud Run v2 service URI (blocked to public internet via ILB ingress)."
  value       = google_cloud_run_v2_service.agent.uri
}

output "serverless_neg_id" {
  description = "Resource ID of the Serverless NEG fronting this Cloud Run service."
  value       = var.serverless_neg_id
}

output "binauthz_attestor_name" {
  description = "Resource name of the Binary Authorization CI attestor."
  value       = google_binary_authorization_attestor.ci_attestor.name
}
