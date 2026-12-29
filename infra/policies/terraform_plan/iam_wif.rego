package terraform.plan.iam_wif

import rego.v1

forbidden_roles := {"roles/owner", "roles/editor", "roles/iam.securityAdmin"}

public_principals := {"allUsers", "allAuthenticatedUsers"}

active_changes contains rc if {
	some rc in input.resource_changes
	some action in rc.change.actions
	action in {"create", "update"}
}

has_wif_repo_condition(rc) if {
	cond := rc.change.after.attribute_condition
	is_string(cond)
	regex.match(`\bassertion\.repository\b`, cond)
}

has_wif_env_or_ref_condition(rc) if {
	cond := rc.change.after.attribute_condition
	is_string(cond)
	contains(cond, "assertion.environment")
}

has_wif_env_or_ref_condition(rc) if {
	cond := rc.change.after.attribute_condition
	is_string(cond)
	contains(cond, "assertion.ref")
}

deny contains msg if {
	some rc in active_changes
	rc.type == "google_service_account_key"
	msg := sprintf("IAM-001: Static service account key resource '%s' is prohibited; use WIF or Agent Identity", [rc.address])
}

deny contains msg if {
	some rc in active_changes
	rc.type in {"google_project_iam_member", "google_project_iam_binding"}
	rc.change.after.role in forbidden_roles
	msg := sprintf("IAM-002: Overly broad role '%s' is prohibited on '%s'", [rc.change.after.role, rc.address])
}

deny contains msg if {
	some rc in active_changes
	rc.type in {
		"google_cloud_run_v2_service_iam_member",
		"google_storage_bucket_iam_member",
		"google_artifact_registry_repository_iam_member",
	}
	rc.change.after.member in public_principals
	msg := sprintf("IAM-003: Public principal '%s' is prohibited on '%s'", [rc.change.after.member, rc.address])
}

deny contains msg if {
	some rc in active_changes
	rc.type in {
		"google_cloud_run_v2_service_iam_binding",
		"google_storage_bucket_iam_binding",
		"google_artifact_registry_repository_iam_binding",
	}
	some m in rc.change.after.members
	m in public_principals
	msg := sprintf("IAM-003: Public principal '%s' is prohibited in binding '%s'", [m, rc.address])
}

deny contains msg if {
	some rc in active_changes
	rc.type == "google_iam_workload_identity_pool_provider"
	not has_wif_repo_condition(rc)
	msg := sprintf("WIF-001: WIF provider '%s' must restrict assertion.repository in attribute_condition", [rc.address])
}

deny contains msg if {
	some rc in active_changes
	rc.type == "google_iam_workload_identity_pool_provider"
	not has_wif_env_or_ref_condition(rc)
	msg := sprintf("WIF-002: WIF provider '%s' must restrict assertion.environment or assertion.ref in attribute_condition", [rc.address])
}
