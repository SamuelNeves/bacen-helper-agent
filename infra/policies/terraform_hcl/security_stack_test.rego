package terraform.hcl.security_stack_test

import rego.v1

import data.terraform.hcl.security_stack

test_variables_file_without_resources_passes if {
	results := security_stack.deny with input as {
		"variable": {
			"project_id": [{"type": "string", "description": "GCP project"}],
		},
	}
	count(results) == 0
}

test_compliant_hcl_security_stack_passes if {
	results := security_stack.deny with input as {
		"resource": {
			"google_storage_bucket": {
				"corpus": [{
					"uniform_bucket_level_access": true,
					"public_access_prevention": "enforced",
					"versioning": [{"enabled": true}],
					"encryption": [{"default_kms_key_name": "${var.cmek_storage_key_id}"}],
					"logging": [{"log_bucket": "${var.access_logs_bucket_name}"}],
				}],
			},
			"google_kms_crypto_key": {
				"primary": [{
					"purpose": "ENCRYPT_DECRYPT",
					"rotation_period": "7776000s",
					"lifecycle": [{"prevent_destroy": true}],
				}],
			},
			"google_cloud_run_v2_service": {
				"agent": [{
					"ingress": "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER",
					"binary_authorization": [{"evaluation_mode": "PROJECT_SINGLETON_POLICY_ENFORCE"}],
					"template": [{
						"encryption_key": "${var.cmek_cloud_run_key_id}",
						"vpc_access": [{"egress": "ALL_TRAFFIC"}],
					}],
				}],
			},
			"google_compute_backend_service": {
				"agent_backend": [{
					"security_policy": "${google_compute_security_policy.cloud_armor.id}",
					"iap": [{"enabled": true}],
				}],
			},
			"google_iam_workload_identity_pool_provider": {
				"github": [{
					"attribute_condition": "assertion.repository == 'org/repo' && assertion.environment == 'staging'",
				}],
			},
			"google_vertex_ai_reasoning_engine": {
				"bacen_agent": [{
					"encryption_spec": [{"kms_key_name": "${var.cmek_vertex_ai_key_id}"}],
					"spec": [{"identity_type": "AGENT_IDENTITY"}],
				}],
			},
		},
	}
	count(results) == 0
}

test_static_sa_key_denied if {
	results := security_stack.deny with input as {
		"resource": {
			"google_service_account_key": {
				"bad_key": [{"service_account_id": "sa"}],
			},
		},
	}
	count(results) == 1
}

test_public_cloud_run_and_missing_cmek_denied if {
	results := security_stack.deny with input as {
		"resource": {
			"google_cloud_run_v2_service": {
				"exposed": [{
					"ingress": "INGRESS_TRAFFIC_ALL",
					"template": [{}],
				}],
			},
			"google_cloud_run_v2_service_iam_member": {
				"public_invoker": [{
					"role": "roles/run.invoker",
					"member": "allUsers",
				}],
			},
		},
	}
	count(results) == 5
}

test_weak_wif_condition_denied if {
	results := security_stack.deny with input as {
		"resource": {
			"google_iam_workload_identity_pool_provider": {
				"weak": [{
					"attribute_condition": "assertion.repository_owner == 'someone'",
				}],
			},
		},
	}
	count(results) == 2
}

test_unhardened_bucket_denied if {
	results := security_stack.deny with input as {
		"resource": {
			"google_storage_bucket": {
				"weak_bucket": [{
					"uniform_bucket_level_access": false,
					"public_access_prevention": "inherited",
				}],
			},
		},
	}
	count(results) == 5
}
