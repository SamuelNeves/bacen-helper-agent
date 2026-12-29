output "state_bucket_name" {
  description = "Name of the CMEK-encrypted GCS bucket storing Terraform state."
  value       = google_storage_bucket.tfstate.name
}

output "tfstate_kms_key_id" {
  description = "Resource ID of the KMS CMEK key protecting Terraform state."
  value       = google_kms_crypto_key.tfstate.id
}

output "deployer_sa_email" {
  description = "Email address of the environment CI deployer service account."
  value       = google_service_account.bootstrap_deployer.email
}

output "wif_provider_name" {
  description = "Full resource name of the GitHub OIDC Workload Identity Pool Provider."
  value       = google_iam_workload_identity_pool_provider.github.name
}
