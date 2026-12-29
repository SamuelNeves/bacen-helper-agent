package terraform.plan.cmek_test

import rego.v1

import data.terraform.plan.cmek

test_all_compliant_cmek_resources_pass if {
	plan := {"resource_changes": [
		{
			"address": "module.data.google_storage_bucket.corpus",
			"type": "google_storage_bucket",
			"change": {
				"actions": ["create"],
				"after": {"encryption": [{"default_kms_key_name": "projects/p/locations/r/keyRings/kr/cryptoKeys/k"}]},
			},
		},
		{
			"address": "module.obs.google_bigquery_dataset.telemetry",
			"type": "google_bigquery_dataset",
			"change": {
				"actions": ["create"],
				"after": {"default_encryption_configuration": [{"kms_key_name": "projects/p/locations/r/keyRings/kr/cryptoKeys/k"}]},
			},
		},
		{
			"address": "module.data.google_artifact_registry_repository.containers",
			"type": "google_artifact_registry_repository",
			"change": {
				"actions": ["create"],
				"after": {"kms_key_name": "projects/p/locations/r/keyRings/kr/cryptoKeys/k"},
			},
		},
		{
			"address": "module.data.google_firestore_database.sessions",
			"type": "google_firestore_database",
			"change": {
				"actions": ["create"],
				"after": {"cmek_config": [{"kms_key_name": "projects/p/locations/r/keyRings/kr/cryptoKeys/k"}]},
			},
		},
		{
			"address": "module.obs.google_logging_project_bucket_config.audit",
			"type": "google_logging_project_bucket_config",
			"change": {
				"actions": ["create"],
				"after": {"cmek_settings": [{"kms_key_name": "projects/p/locations/r/keyRings/kr/cryptoKeys/k"}]},
			},
		},
		{
			"address": "module.run.google_cloud_run_v2_service.agent",
			"type": "google_cloud_run_v2_service",
			"change": {
				"actions": ["create"],
				"after": {"template": [{"encryption_key": "projects/p/locations/r/keyRings/kr/cryptoKeys/k"}]},
			},
		},
		{
			"address": "module.rt.google_vertex_ai_reasoning_engine.bacen",
			"type": "google_vertex_ai_reasoning_engine",
			"change": {
				"actions": ["create"],
				"after": {"encryption_spec": [{"kms_key_name": "projects/p/locations/r/keyRings/kr/cryptoKeys/k"}]},
			},
		},
		{
			"address": "module.kms.google_kms_crypto_key.sym",
			"type": "google_kms_crypto_key",
			"change": {
				"actions": ["create"],
				"after": {"purpose": "ENCRYPT_DECRYPT", "rotation_period": "7776000s"},
			},
		},
		{
			"address": "module.data.google_secret_manager_secret.hmac",
			"type": "google_secret_manager_secret",
			"change": {
				"actions": ["create"],
				"after": {
					"replication": [{
						"user_managed": [{
							"replicas": [{
								"location": "southamerica-east1",
								"customer_managed_encryption": [{"kms_key_name": "projects/p/locations/r/keyRings/kr/cryptoKeys/k"}],
							}],
						}],
					}],
				},
			},
		},
	]}
	results := cmek.deny with input as plan
	count(results) == 0
}

test_missing_gcs_cmek_denied if {
	plan := {"resource_changes": [{
		"address": "google_storage_bucket.unencrypted",
		"type": "google_storage_bucket",
		"change": {"actions": ["create"], "after": {}},
	}]}
	results := cmek.deny with input as plan
	count(results) == 1
}

test_excessive_kms_rotation_denied if {
	plan := {"resource_changes": [{
		"address": "google_kms_crypto_key.slow_rotation",
		"type": "google_kms_crypto_key",
		"change": {
			"actions": ["create"],
			"after": {"purpose": "ENCRYPT_DECRYPT", "rotation_period": "31536000s"},
		},
	}]}
	results := cmek.deny with input as plan
	count(results) == 1
}

test_missing_secret_cmek_denied if {
	plan := {"resource_changes": [{
		"address": "google_secret_manager_secret.auto",
		"type": "google_secret_manager_secret",
		"change": {"actions": ["create"], "after": {"replication": [{"auto": [{}]}]}},
	}]}
	results := cmek.deny with input as plan
	count(results) == 1
}

test_delete_action_ignored if {
	plan := {"resource_changes": [{
		"address": "google_storage_bucket.old",
		"type": "google_storage_bucket",
		"change": {"actions": ["delete"], "after": null},
	}]}
	results := cmek.deny with input as plan
	count(results) == 0
}
