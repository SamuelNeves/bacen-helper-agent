package terraform.plan.network_runtime

import rego.v1

active_changes contains rc if {
	some rc in input.resource_changes
	some action in rc.change.actions
	action in {"create", "update"}
}

has_internal_lb_ingress(rc) if {
	rc.change.after.ingress == "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER"
}

has_binauthz_enforced(rc) if {
	rc.change.after.binary_authorization[0].use_default == true
}

has_binauthz_enforced(rc) if {
	p := rc.change.after.binary_authorization[0].policy
	is_string(p)
	p != ""
}

has_all_traffic_vpc_egress(rc) if {
	rc.change.after.template[0].vpc_access[0].egress == "ALL_TRAFFIC"
}

has_cloud_armor_policy(rc) if {
	sp := rc.change.after.security_policy
	is_string(sp)
	sp != ""
}

has_iap_enabled(rc) if {
	rc.change.after.iap[0].enabled == true
}

has_agent_identity(rc) if {
	rc.change.after.spec[0].identity_type == "AGENT_IDENTITY"
}

deny contains msg if {
	some rc in active_changes
	rc.type == "google_cloud_run_v2_service"
	not has_internal_lb_ingress(rc)
	msg := sprintf("NET-001: Cloud Run service '%s' must set ingress = 'INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER'", [rc.address])
}

deny contains msg if {
	some rc in active_changes
	rc.type == "google_cloud_run_v2_service"
	not has_binauthz_enforced(rc)
	msg := sprintf("SUP-001: Cloud Run service '%s' must enforce Binary Authorization", [rc.address])
}

deny contains msg if {
	some rc in active_changes
	rc.type == "google_cloud_run_v2_service"
	not has_all_traffic_vpc_egress(rc)
	msg := sprintf("NET-002: Cloud Run service '%s' must route ALL_TRAFFIC through Direct VPC Egress", [rc.address])
}

deny contains msg if {
	some rc in active_changes
	rc.type == "google_compute_backend_service"
	not has_cloud_armor_policy(rc)
	msg := sprintf("NET-003: Backend service '%s' must attach a Cloud Armor security_policy", [rc.address])
}

deny contains msg if {
	some rc in active_changes
	rc.type == "google_compute_backend_service"
	not has_iap_enabled(rc)
	msg := sprintf("NET-004: Backend service '%s' must enable Identity-Aware Proxy (iap.enabled = true)", [rc.address])
}

deny contains msg if {
	some rc in active_changes
	rc.type == "google_vertex_ai_reasoning_engine"
	not has_agent_identity(rc)
	msg := sprintf("AI-001: Vertex AI Reasoning Engine '%s' must set spec.identity_type = 'AGENT_IDENTITY'", [rc.address])
}
