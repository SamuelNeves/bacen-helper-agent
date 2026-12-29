package terraform.plan.network_runtime_test

import rego.v1

import data.terraform.plan.network_runtime

test_compliant_network_and_runtime_pass if {
	plan := {"resource_changes": [
		{
			"address": "module.run.google_cloud_run_v2_service.agent",
			"type": "google_cloud_run_v2_service",
			"change": {
				"actions": ["create"],
				"after": {
					"ingress": "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER",
					"binary_authorization": [{"evaluation_mode": "PROJECT_SINGLETON_POLICY_ENFORCE"}],
					"template": [{"vpc_access": [{"egress": "ALL_TRAFFIC"}]}],
				},
			},
		},
		{
			"address": "module.net.google_compute_backend_service.agent_backend",
			"type": "google_compute_backend_service",
			"change": {
				"actions": ["create"],
				"after": {
					"security_policy": "projects/p/global/securityPolicies/cloud-armor",
					"iap": [{"enabled": true}],
				},
			},
		},
		{
			"address": "module.rt.google_vertex_ai_reasoning_engine.bacen",
			"type": "google_vertex_ai_reasoning_engine",
			"change": {
				"actions": ["create"],
				"after": {
					"spec": [{"identity_type": "AGENT_IDENTITY"}],
				},
			},
		},
	]}
	results := network_runtime.deny with input as plan
	count(results) == 0
}

test_exposed_cloud_run_without_binauthz_or_vpc_denied if {
	plan := {"resource_changes": [{
		"address": "google_cloud_run_v2_service.insecure",
		"type": "google_cloud_run_v2_service",
		"change": {
			"actions": ["create"],
			"after": {
				"ingress": "INGRESS_TRAFFIC_ALL",
				"template": [{"vpc_access": [{"egress": "PRIVATE_RANGES_ONLY"}]}],
			},
		},
	}]}
	results := network_runtime.deny with input as plan
	count(results) == 3
}

test_backend_without_cloud_armor_or_iap_denied if {
	plan := {"resource_changes": [{
		"address": "google_compute_backend_service.unprotected",
		"type": "google_compute_backend_service",
		"change": {
			"actions": ["update"],
			"after": {
				"security_policy": "",
				"iap": [{"enabled": false}],
			},
		},
	}]}
	results := network_runtime.deny with input as plan
	count(results) == 2
}

test_reasoning_engine_without_agent_identity_denied if {
	plan := {"resource_changes": [{
		"address": "google_vertex_ai_reasoning_engine.legacy",
		"type": "google_vertex_ai_reasoning_engine",
		"change": {
			"actions": ["create"],
			"after": {
				"spec": [{"identity_type": "SERVICE_ACCOUNT"}],
			},
		},
	}]}
	results := network_runtime.deny with input as plan
	count(results) == 1
}
