locals {
  environment_name = "prod"
  name_prefix      = "bacen-helper-prd"
  service_name     = "bacen-helper-agent-prod"

  common_labels = {
    app         = "bacen-helper-agent"
    environment = local.environment_name
    managed_by  = "terraform"
    compliance  = "bacen-cmn-4893"
  }
}

module "kms_cmek" {
  source = "../../modules/kms_cmek"

  project_id           = var.project_id
  project_number       = var.project_number
  region               = var.region
  ai_region            = var.ai_region
  name_prefix          = local.name_prefix
  kms_protection_level = var.kms_protection_level
  common_labels        = local.common_labels
}

module "iam_wif" {
  source = "../../modules/iam_wif"

  project_id              = var.project_id
  environment_name        = local.environment_name
  name_prefix             = local.name_prefix
  github_repository_owner = var.github_repository_owner
  github_repository       = var.github_repository
  github_environment_name = "production"
  enable_org_policies     = var.enable_org_policies
}

module "network_perimeter" {
  source = "../../modules/network_perimeter"

  project_id                  = var.project_id
  project_number              = var.project_number
  region                      = var.region
  name_prefix                 = local.name_prefix
  cloud_run_service_name      = local.service_name
  runtime_sa_email            = module.iam_wif.runtime_sa_email
  deployer_sa_email           = module.iam_wif.deployer_sa_email
  domain_name                 = var.domain_name
  allowed_egress_hosts        = ["www.bcb.gov.br"]
  rate_limit_requests_per_min = 60
  access_policy_id            = var.access_policy_id
  vpc_sc_enforcement_mode     = "enforced"
}

module "data_knowledge" {
  source = "../../modules/data_knowledge"

  providers = {
    google      = google
    google-beta = google-beta
  }

  project_id                    = var.project_id
  region                        = var.region
  ai_region                     = var.ai_region
  environment_name              = local.environment_name
  name_prefix                   = local.name_prefix
  corpus_bucket_name            = var.corpus_bucket_name
  access_logs_bucket_name       = var.access_logs_bucket_name
  cmek_storage_key_id           = module.kms_cmek.cmek_keys.storage
  cmek_artifact_registry_key_id = module.kms_cmek.cmek_keys.artifact_registry
  cmek_database_key_id          = module.kms_cmek.cmek_keys.database
  cmek_secret_manager_key_id    = module.kms_cmek.cmek_keys.secret_manager
  runtime_sa_email              = module.iam_wif.runtime_sa_email
  deployer_sa_email             = module.iam_wif.deployer_sa_email
  common_labels                 = local.common_labels
}

module "cloud_run_agent" {
  count  = var.enable_cloud_run ? 1 : 0
  source = "../../modules/cloud_run_agent"

  project_id                      = var.project_id
  project_number                  = var.project_number
  region                          = var.region
  ai_region                       = var.ai_region
  environment_name                = local.environment_name
  service_name                    = local.service_name
  container_image                 = var.container_image
  runtime_sa_email                = module.iam_wif.runtime_sa_email
  cmek_cloud_run_key_id           = module.kms_cmek.cmek_keys.cloud_run
  binauthz_signing_key_version_id = module.kms_cmek.binauthz_signing_key_version_id
  binauthz_public_key_pem         = var.binauthz_public_key_pem
  vpc_id                          = module.network_perimeter.vpc_id
  subnet_id                       = module.network_perimeter.subnet_id
  swp_proxy_url                   = module.network_perimeter.swp_proxy_url
  serverless_neg_id               = module.network_perimeter.serverless_neg_id
  model_armor_template_id         = module.data_knowledge.model_armor_template_id
  corpus_bucket_name              = module.data_knowledge.corpus_bucket_name
  rag_corpus_id                   = var.rag_corpus_id
  secret_ids                      = module.data_knowledge.secret_ids
  min_instances                   = 1
  max_instances                   = 20
  deletion_protection             = true
  pinned_stable_revision          = var.pinned_stable_revision
  daily_budget_usd                = "100.0"
  common_labels                   = local.common_labels
}

module "agent_runtime" {
  source = "../../modules/agent_runtime"

  providers = {
    google      = google
    google-beta = google-beta
  }

  project_id              = var.project_id
  ai_region               = var.ai_region
  environment_name        = local.environment_name
  name_prefix             = local.name_prefix
  enable_agent_runtime    = var.enable_agent_runtime
  cmek_vertex_ai_key_id   = module.kms_cmek.cmek_keys.vertex_ai
  model_armor_template_id = module.data_knowledge.model_armor_template_id
  corpus_bucket_name      = module.data_knowledge.corpus_bucket_name
  min_instances           = 1
  max_instances           = 10
}

module "observability" {
  source = "../../modules/observability"

  project_id               = var.project_id
  region                   = var.region
  name_prefix              = local.name_prefix
  cmek_logging_key_id      = module.kms_cmek.cmek_keys.logging
  cmek_bigquery_key_id     = module.kms_cmek.cmek_keys.bigquery
  deployer_sa_email        = module.iam_wif.deployer_sa_email
  runtime_sa_email         = module.iam_wif.runtime_sa_email
  cloud_run_service_name   = local.service_name
  audit_log_retention_days = 1825
  enable_scc_bq_export     = var.enable_scc_bq_export
  notification_channels    = var.notification_channels
  common_labels            = local.common_labels
}
