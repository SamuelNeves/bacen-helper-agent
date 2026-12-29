output "runtime_sa_email" {
  description = "Email address of the least-privilege Cloud Run runtime service account."
  value       = google_service_account.runtime_sa.email
}

output "runtime_sa_name" {
  description = "Fully qualified resource name of the runtime service account."
  value       = google_service_account.runtime_sa.name
}

output "deployer_sa_email" {
  description = "Email address of the keyless WIF CI deployer service account."
  value       = google_service_account.deployer_sa.email
}

output "deployer_sa_name" {
  description = "Fully qualified resource name of the CI deployer service account."
  value       = google_service_account.deployer_sa.name
}

output "wif_pool_name" {
  description = "Resource name of the GitHub Actions Workload Identity Pool."
  value       = google_iam_workload_identity_pool.github.name
}

output "wif_provider_name" {
  description = "Resource name of the GitHub Actions OIDC Workload Identity Pool Provider."
  value       = google_iam_workload_identity_pool_provider.github.name
}
