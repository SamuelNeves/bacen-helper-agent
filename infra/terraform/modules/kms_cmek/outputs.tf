output "primary_key_ring_id" {
  description = "Resource ID of the primary regional KMS key ring."
  value       = google_kms_key_ring.primary.id
}

output "ai_key_ring_id" {
  description = "Resource ID of the KMS key ring hosting Vertex AI CMEK keys."
  value       = local.ai_key_ring_id
}

output "cmek_keys" {
  description = "Map of domain names to Cloud KMS CMEK crypto key resource IDs."
  value = {
    storage           = google_kms_crypto_key.primary_cmek["storage"].id
    bigquery          = google_kms_crypto_key.primary_cmek["bigquery"].id
    artifact_registry = google_kms_crypto_key.primary_cmek["artifact_registry"].id
    logging           = google_kms_crypto_key.primary_cmek["logging"].id
    database          = google_kms_crypto_key.primary_cmek["database"].id
    secret_manager    = google_kms_crypto_key.primary_cmek["secret_manager"].id
    cloud_run         = google_kms_crypto_key.primary_cmek["cloud_run"].id
    vertex_ai         = google_kms_crypto_key.vertex_ai_cmek.id
  }
}

output "binauthz_signing_key_id" {
  description = "Resource ID of the asymmetric KMS signing key for Binary Authorization."
  value       = google_kms_crypto_key.binauthz_signing.id
}

output "binauthz_signing_key_version_id" {
  description = "Primary crypto key version path for Binary Authorization signing."
  value       = "${google_kms_crypto_key.binauthz_signing.id}/cryptoKeyVersions/1"
}
