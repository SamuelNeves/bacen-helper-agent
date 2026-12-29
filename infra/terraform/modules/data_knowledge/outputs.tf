output "corpus_bucket_name" {
  description = "Name of the CMEK-encrypted GCS bucket holding the BACEN regulatory corpus."
  value       = google_storage_bucket.corpus.name
}

output "artifact_registry_url" {
  description = "Fully qualified Artifact Registry Docker repository URL."
  value       = "${var.region}-docker.pkg.dev/${var.project_id}/${google_artifact_registry_repository.containers.repository_id}"
}

output "firestore_database_id" {
  description = "Resource ID of the CMEK-encrypted Firestore Native database."
  value       = google_firestore_database.sessions.id
}

output "secret_ids" {
  description = "Map of logical secret keys to Secret Manager secret IDs."
  value       = { for k, v in google_secret_manager_secret.app_secrets : k => v.secret_id }
}

output "model_armor_template_id" {
  description = "Fully qualified resource name of the Model Armor guardrail template."
  value       = google_model_armor_template.bacen_guardrail.name
}
