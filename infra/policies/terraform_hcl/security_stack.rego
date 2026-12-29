package terraform.hcl.security_stack

import rego.v1

max_kms_rotation_seconds := 7776000 # 90 days

forbidden_roles := {"roles/owner", "roles/editor", "roles/iam.securityAdmin"}

public_principals := {"allUsers", "allAuthenticatedUsers"}

first_block(val) := val[0] if {
	is_array(val)
	count(val) > 0
} else := val if {
	is_object(val)
}

non_empty_string(v) if {
	is_string(v)
	v != ""
}

resources_of_type(rtype) contains {"name": name, "config": cfg} if {
	some name, raw in input.resource[rtype]
	cfg := first_block(raw)
}

has_valid_rotation(cfg) if {
	period_str := cfg.rotation_period
	is_string(period_str)
	endswith(period_str, "s")
	secs := to_number(trim_suffix(period_str, "s"))
	secs > 0
	secs <= max_kms_rotation_seconds
}

has_prevent_destroy(cfg) if {
	lc := first_block(cfg.lifecycle)
	lc.prevent_destroy == true
}

has_gcs_cmek(cfg) if {
	enc := first_block(cfg.encryption)
	non_empty_string(enc.default_kms_key_name)
}

has_gcs_versioning(cfg) if {
	ver := first_block(cfg.versioning)
	ver.enabled == true
}

has_gcs_logging(cfg) if {
	log := first_block(cfg.logging)
	non_empty_string(log.log_bucket)
}

has_bq_cmek(cfg) if {
	enc := first_block(cfg.default_encryption_configuration)
	non_empty_string(enc.kms_key_name)
}

has_ar_immutable_tags(cfg) if {
	dc := first_block(cfg.docker_config)
	dc.immutable_tags == true
}

has_firestore_cmek(cfg) if {
	cmek := first_block(cfg.cmek_config)
	non_empty_string(cmek.kms_key_name)
}

has_logging_cmek(cfg) if {
	cmek := first_block(cfg.cmek_settings)
	non_empty_string(cmek.kms_key_name)
}

has_cloud_run_binauthz(cfg) if {
	ba := first_block(cfg.binary_authorization)
	ba.use_default == true
}

has_cloud_run_binauthz(cfg) if {
	ba := first_block(cfg.binary_authorization)
	non_empty_string(ba.policy)
}

has_cloud_run_cmek(cfg) if {
	tpl := first_block(cfg.template)
	non_empty_string(tpl.encryption_key)
}

has_cloud_run_all_traffic_vpc(cfg) if {
	tpl := first_block(cfg.template)
	vpc := first_block(tpl.vpc_access)
	vpc.egress == "ALL_TRAFFIC"
}

has_backend_iap(cfg) if {
	iap := first_block(cfg.iap)
	iap.enabled == true
}

has_reasoning_engine_cmek(cfg) if {
	enc := first_block(cfg.encryption_spec)
	non_empty_string(enc.kms_key_name)
}

has_reasoning_engine_agent_identity(cfg) if {
	spec := first_block(cfg.spec)
	spec.identity_type == "AGENT_IDENTITY"
}

has_wif_repo_condition(cfg) if {
	cond := cfg.attribute_condition
	is_string(cond)
	regex.match(`\bassertion\.repository\b`, cond)
}

has_wif_env_or_ref_condition(cfg) if {
	cond := cfg.attribute_condition
	is_string(cond)
	contains(cond, "assertion.environment")
}

has_wif_env_or_ref_condition(cfg) if {
	cond := cfg.attribute_condition
	is_string(cond)
	contains(cond, "assertion.ref")
}

deny contains msg if {
	some res in resources_of_type("google_service_account_key")
	msg := sprintf("HCL-IAM-001: Static service account key '%s' is prohibited; use WIF or Agent Identity", [res.name])
}

deny contains msg if {
	some rtype in {"google_project_iam_member", "google_project_iam_binding"}
	some res in resources_of_type(rtype)
	res.config.role in forbidden_roles
	msg := sprintf("HCL-IAM-002: Overly broad role '%s' is prohibited on %s.%s", [res.config.role, rtype, res.name])
}

deny contains msg if {
	some rtype in {
		"google_cloud_run_v2_service_iam_member",
		"google_storage_bucket_iam_member",
		"google_artifact_registry_repository_iam_member",
	}
	some res in resources_of_type(rtype)
	res.config.member in public_principals
	msg := sprintf("HCL-IAM-003: Public principal '%s' is prohibited on %s.%s", [res.config.member, rtype, res.name])
}

deny contains msg if {
	some rtype in {
		"google_cloud_run_v2_service_iam_binding",
		"google_storage_bucket_iam_binding",
		"google_artifact_registry_repository_iam_binding",
	}
	some res in resources_of_type(rtype)
	some m in res.config.members
	m in public_principals
	msg := sprintf("HCL-IAM-003: Public principal '%s' is prohibited on %s.%s", [m, rtype, res.name])
}

deny contains msg if {
	some res in resources_of_type("google_iam_workload_identity_pool_provider")
	not has_wif_repo_condition(res.config)
	msg := sprintf("HCL-WIF-001: WIF provider '%s' must restrict assertion.repository in attribute_condition", [res.name])
}

deny contains msg if {
	some res in resources_of_type("google_iam_workload_identity_pool_provider")
	not has_wif_env_or_ref_condition(res.config)
	msg := sprintf("HCL-WIF-002: WIF provider '%s' must restrict assertion.environment or assertion.ref in attribute_condition", [res.name])
}

deny contains msg if {
	some res in resources_of_type("google_storage_bucket")
	not has_gcs_cmek(res.config)
	msg := sprintf("HCL-CMEK-001: GCS bucket '%s' must define encryption.default_kms_key_name", [res.name])
}

deny contains msg if {
	some res in resources_of_type("google_storage_bucket")
	res.config.uniform_bucket_level_access != true
	msg := sprintf("HCL-GCS-001: GCS bucket '%s' must enable uniform_bucket_level_access = true", [res.name])
}

deny contains msg if {
	some res in resources_of_type("google_storage_bucket")
	res.config.public_access_prevention != "enforced"
	msg := sprintf("HCL-GCS-002: GCS bucket '%s' must set public_access_prevention = 'enforced'", [res.name])
}

deny contains msg if {
	some res in resources_of_type("google_storage_bucket")
	not has_gcs_versioning(res.config)
	msg := sprintf("HCL-GCS-003: GCS bucket '%s' must enable object versioning", [res.name])
}

deny contains msg if {
	some res in resources_of_type("google_storage_bucket")
	not has_gcs_logging(res.config)
	msg := sprintf("HCL-GCS-004: GCS bucket '%s' must configure access logging", [res.name])
}

deny contains msg if {
	some res in resources_of_type("google_bigquery_dataset")
	not has_bq_cmek(res.config)
	msg := sprintf("HCL-CMEK-002: BigQuery dataset '%s' must define default_encryption_configuration.kms_key_name", [res.name])
}

deny contains msg if {
	some res in resources_of_type("google_artifact_registry_repository")
	not non_empty_string(res.config.kms_key_name)
	msg := sprintf("HCL-CMEK-003: Artifact Registry repo '%s' must define kms_key_name", [res.name])
}

deny contains msg if {
	some res in resources_of_type("google_artifact_registry_repository")
	not has_ar_immutable_tags(res.config)
	msg := sprintf("HCL-SUP-001: Artifact Registry repo '%s' must enable docker_config.immutable_tags = true", [res.name])
}

deny contains msg if {
	some res in resources_of_type("google_firestore_database")
	not has_firestore_cmek(res.config)
	msg := sprintf("HCL-CMEK-004: Firestore database '%s' must define cmek_config.kms_key_name", [res.name])
}

deny contains msg if {
	some res in resources_of_type("google_logging_project_bucket_config")
	not has_logging_cmek(res.config)
	msg := sprintf("HCL-CMEK-005: Cloud Logging bucket '%s' must define cmek_settings.kms_key_name", [res.name])
}

deny contains msg if {
	some res in resources_of_type("google_logging_project_bucket_config")
	res.config.locked != true
	msg := sprintf("HCL-AUD-001: Cloud Logging bucket '%s' must set locked = true for tamper-evident retention", [res.name])
}

deny contains msg if {
	some res in resources_of_type("google_kms_crypto_key")
	res.config.purpose == "ENCRYPT_DECRYPT"
	not has_valid_rotation(res.config)
	msg := sprintf("HCL-CMEK-006: Symmetric KMS key '%s' must set rotation_period <= 7776000s (90 days)", [res.name])
}

deny contains msg if {
	some res in resources_of_type("google_kms_crypto_key")
	not has_prevent_destroy(res.config)
	msg := sprintf("HCL-CMEK-007: KMS key '%s' must set lifecycle.prevent_destroy = true", [res.name])
}

deny contains msg if {
	some res in resources_of_type("google_cloud_run_v2_service")
	res.config.ingress != "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER"
	msg := sprintf("HCL-NET-001: Cloud Run service '%s' must set ingress = 'INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER'", [res.name])
}

deny contains msg if {
	some res in resources_of_type("google_cloud_run_v2_service")
	not has_cloud_run_binauthz(res.config)
	msg := sprintf("HCL-SUP-002: Cloud Run service '%s' must enforce Binary Authorization", [res.name])
}

deny contains msg if {
	some res in resources_of_type("google_cloud_run_v2_service")
	not has_cloud_run_cmek(res.config)
	msg := sprintf("HCL-CMEK-008: Cloud Run service '%s' must set template.encryption_key", [res.name])
}

deny contains msg if {
	some res in resources_of_type("google_cloud_run_v2_service")
	not has_cloud_run_all_traffic_vpc(res.config)
	msg := sprintf("HCL-NET-002: Cloud Run service '%s' must set template.vpc_access.egress = 'ALL_TRAFFIC'", [res.name])
}

deny contains msg if {
	some res in resources_of_type("google_compute_backend_service")
	not non_empty_string(res.config.security_policy)
	msg := sprintf("HCL-NET-003: Backend service '%s' must attach a Cloud Armor security_policy", [res.name])
}

deny contains msg if {
	some res in resources_of_type("google_compute_backend_service")
	not has_backend_iap(res.config)
	msg := sprintf("HCL-NET-004: Backend service '%s' must enable iap.enabled = true", [res.name])
}

deny contains msg if {
	some res in resources_of_type("google_vertex_ai_reasoning_engine")
	not has_reasoning_engine_cmek(res.config)
	msg := sprintf("HCL-CMEK-009: Vertex AI Reasoning Engine '%s' must define encryption_spec.kms_key_name", [res.name])
}

deny contains msg if {
	some res in resources_of_type("google_vertex_ai_reasoning_engine")
	not has_reasoning_engine_agent_identity(res.config)
	msg := sprintf("HCL-AI-001: Vertex AI Reasoning Engine '%s' must set spec.identity_type = 'AGENT_IDENTITY'", [res.name])
}
