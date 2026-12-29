output "vpc_id" {
  description = "Resource ID of the custom-mode VPC network."
  value       = google_compute_network.vpc.id
}

output "subnet_id" {
  description = "Resource ID of the primary Cloud Run Direct VPC Egress subnetwork."
  value       = google_compute_subnetwork.agent_subnet.id
}

output "swp_proxy_url" {
  description = "Internal HTTPS proxy URL pointing to the Secure Web Proxy VIP."
  value       = "https://${google_compute_address.swp_ip.address}:443"
}

output "cloud_armor_policy_id" {
  description = "Resource ID of the Cloud Armor WAF and rate-limiting security policy."
  value       = google_compute_security_policy.cloud_armor.id
}

output "backend_service_id" {
  description = "Resource ID of the IAP and Cloud Armor protected HTTPS backend service."
  value       = google_compute_backend_service.agent_backend.id
}

output "serverless_neg_id" {
  description = "Resource ID of the regional Serverless NEG targeting Cloud Run."
  value       = google_compute_region_network_endpoint_group.cloud_run_neg.id
}

output "lb_ip_address" {
  description = "External static IPv4 address of the External Application Load Balancer."
  value       = google_compute_global_address.lb_ip.address
}
