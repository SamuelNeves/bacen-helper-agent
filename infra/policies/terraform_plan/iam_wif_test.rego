package terraform.plan.iam_wif_test

import rego.v1

import data.terraform.plan.iam_wif

test_least_privilege_iam_and_strict_wif_pass if {
	plan := {"resource_changes": [
		{
			"address": "module.iam.google_project_iam_member.ai",
			"type": "google_project_iam_member",
			"change": {
				"actions": ["create"],
				"after": {"role": "roles/aiplatform.user", "member": "serviceAccount:rt@proj.iam.gserviceaccount.com"},
			},
		},
		{
			"address": "module.run.google_cloud_run_v2_service_iam_member.iap",
			"type": "google_cloud_run_v2_service_iam_member",
			"change": {
				"actions": ["create"],
				"after": {"role": "roles/run.invoker", "member": "serviceAccount:service-123@gcp-sa-iap.iam.gserviceaccount.com"},
			},
		},
		{
			"address": "module.iam.google_iam_workload_identity_pool_provider.github",
			"type": "google_iam_workload_identity_pool_provider",
			"change": {
				"actions": ["create"],
				"after": {
					"attribute_condition": "assertion.repository == 'org/bacen-helper-agent' && assertion.environment == 'production'",
				},
			},
		},
	]}
	results := iam_wif.deny with input as plan
	count(results) == 0
}

test_static_sa_key_denied if {
	plan := {"resource_changes": [{
		"address": "google_service_account_key.leaked",
		"type": "google_service_account_key",
		"change": {"actions": ["create"], "after": {}},
	}]}
	results := iam_wif.deny with input as plan
	count(results) == 1
}

test_primitive_role_denied if {
	plan := {"resource_changes": [{
		"address": "google_project_iam_member.bad_editor",
		"type": "google_project_iam_member",
		"change": {"actions": ["create"], "after": {"role": "roles/editor", "member": "serviceAccount:x@y.iam.gserviceaccount.com"}},
	}]}
	results := iam_wif.deny with input as plan
	count(results) == 1
}

test_public_cloud_run_binding_denied if {
	plan := {"resource_changes": [{
		"address": "google_cloud_run_v2_service_iam_binding.public",
		"type": "google_cloud_run_v2_service_iam_binding",
		"change": {"actions": ["create"], "after": {"role": "roles/run.invoker", "members": ["allUsers"]}},
	}]}
	results := iam_wif.deny with input as plan
	count(results) == 1
}

test_unscoped_wif_provider_denied if {
	plan := {"resource_changes": [{
		"address": "google_iam_workload_identity_pool_provider.open",
		"type": "google_iam_workload_identity_pool_provider",
		"change": {"actions": ["create"], "after": {"attribute_condition": ""}},
	}]}
	results := iam_wif.deny with input as plan
	count(results) == 2
}
