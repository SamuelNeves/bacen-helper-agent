package terraform.plan.cmek

import rego.v1

max_kms_rotation_seconds := 7776000 # 90 days

active_changes contains rc if {
	some rc in input.resource_changes
	some action in rc.change.actions
	action in {"create", "update"}
}

non_empty_string(v) if {
	is_string(v)
	v != ""
}

has_gcs_cmek(rc) if {
	non_empty_string(rc.change.after.encryption[0].default_kms_key_name)
}

has_bq_cmek(rc) if {
	non_empty_string(rc.change.after.default_encryption_configuration[0].kms_key_name)
}

has_ar_cmek(rc) if {
	non_empty_string(rc.change.after.kms_key_name)
}

has_firestore_cmek(rc) if {
	non_empty_string(rc.change.after.cmek_config[0].kms_key_name)
}

has_logging_cmek(rc) if {
	non_empty_string(rc.change.after.cmek_settings[0].kms_key_name)
}

has_cloud_run_cmek(rc) if {
	non_empty_string(rc.change.after.template[0].encryption_key)
}

has_reasoning_engine_cmek(rc) if {
	non_empty_string(rc.change.after.encryption_spec[0].kms_key_name)
}

has_secret_manager_cmek(rc) if {
	some replica in rc.change.after.replication[0].user_managed[0].replicas
	non_empty_string(replica.customer_managed_encryption[0].kms_key_name)
}

has_valid_rotation(rc) if {
	period_str := rc.change.after.rotation_period
	is_string(period_str)
	endswith(period_str, "s")
	secs := to_number(trim_suffix(period_str, "s"))
	secs > 0
	secs <= max_kms_rotation_seconds
}

deny contains msg if {
	some rc in active_changes
	rc.type == "google_storage_bucket"
	not has_gcs_cmek(rc)
	msg := sprintf("CMEK-001: GCS bucket '%s' must define encryption.default_kms_key_name", [rc.address])
}

deny contains msg if {
	some rc in active_changes
	rc.type == "google_bigquery_dataset"
	not has_bq_cmek(rc)
	msg := sprintf("CMEK-002: BigQuery dataset '%s' must define default_encryption_configuration.kms_key_name", [rc.address])
}

deny contains msg if {
	some rc in active_changes
	rc.type == "google_artifact_registry_repository"
	not has_ar_cmek(rc)
	msg := sprintf("CMEK-003: Artifact Registry repo '%s' must define kms_key_name", [rc.address])
}

deny contains msg if {
	some rc in active_changes
	rc.type == "google_firestore_database"
	not has_firestore_cmek(rc)
	msg := sprintf("CMEK-004: Firestore database '%s' must define cmek_config.kms_key_name", [rc.address])
}

deny contains msg if {
	some rc in active_changes
	rc.type == "google_logging_project_bucket_config"
	not has_logging_cmek(rc)
	msg := sprintf("CMEK-005: Cloud Logging bucket '%s' must define cmek_settings.kms_key_name", [rc.address])
}

deny contains msg if {
	some rc in active_changes
	rc.type == "google_cloud_run_v2_service"
	not has_cloud_run_cmek(rc)
	msg := sprintf("CMEK-006: Cloud Run service '%s' must define template.encryption_key", [rc.address])
}

deny contains msg if {
	some rc in active_changes
	rc.type == "google_vertex_ai_reasoning_engine"
	not has_reasoning_engine_cmek(rc)
	msg := sprintf("CMEK-007: Vertex AI Reasoning Engine '%s' must define encryption_spec.kms_key_name", [rc.address])
}

deny contains msg if {
	some rc in active_changes
	rc.type == "google_kms_crypto_key"
	rc.change.after.purpose == "ENCRYPT_DECRYPT"
	not has_valid_rotation(rc)
	msg := sprintf("CMEK-008: Symmetric KMS key '%s' must set rotation_period <= 7776000s (90 days)", [rc.address])
}

deny contains msg if {
	some rc in active_changes
	rc.type == "google_secret_manager_secret"
	not has_secret_manager_cmek(rc)
	msg := sprintf("CMEK-009: Secret Manager secret '%s' must configure user-managed CMEK encryption", [rc.address])
}
