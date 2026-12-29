output "reasoning_engine_id" {
  description = "Resource ID of the Vertex AI Reasoning Engine when Target B is enabled."
  value       = var.enable_agent_runtime ? google_vertex_ai_reasoning_engine.bacen_agent[0].id : ""
}

output "agent_spiffe_principal" {
  description = "SPIFFE Agent Identity principal URI bound to least-privilege IAM roles."
  value       = var.enable_agent_runtime ? google_vertex_ai_reasoning_engine.bacen_agent[0].spec[0].effective_identity : ""
}
