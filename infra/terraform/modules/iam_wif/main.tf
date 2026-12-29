terraform {
  required_version = ">= 1.10.0"

  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 7.0"
    }
  }
}

locals {
  runtime_project_roles = toset([
    "roles/aiplatform.user",
    "roles/modelarmor.user",
    "roles/datastore.user",
    "roles/logging.logWriter",
    "roles/cloudtrace.agent",
    "roles/monitoring.metricWriter",
  ])

  deployer_project_roles = toset([
    "roles/artifactregistry.writer",
    "roles/bigquery.dataEditor",
    "roles/binaryauthorization.attestorsVerifier",
    "roles/cloudkms.signerVerifier",
    "roles/compute.networkAdmin",
    "roles/compute.securityAdmin",
    "roles/datastore.owner",
    "roles/logging.configWriter",
    "roles/modelarmor.admin",
    "roles/monitoring.editor",
    "roles/run.developer",
  ])
}

resource "google_service_account" "runtime_sa" {
  project      = var.project_id
  account_id   = "${var.name_prefix}-runtime"
  display_name = "BACEN Helper Agent Runtime SA (${var.environment_name})"
  description  = "Least-privilege runtime identity for Cloud Run advisory workload."
}

resource "google_project_iam_member" "runtime_roles" {
  for_each = local.runtime_project_roles

  project = var.project_id
  role    = each.value
  member  = "serviceAccount:${google_service_account.runtime_sa.email}"
}

resource "google_service_account" "deployer_sa" {
  project      = var.project_id
  account_id   = "${var.name_prefix}-deployer"
  display_name = "BACEN Helper Agent CI Deployer SA (${var.environment_name})"
  description  = "Keyless GitHub Actions WIF deployment service account."
}

resource "google_project_iam_member" "deployer_roles" {
  for_each = local.deployer_project_roles

  project = var.project_id
  role    = each.value
  member  = "serviceAccount:${google_service_account.deployer_sa.email}"
}

resource "google_service_account_iam_member" "deployer_act_as_runtime" {
  service_account_id = google_service_account.runtime_sa.name
  role               = "roles/iam.serviceAccountUser"
  member             = "serviceAccount:${google_service_account.deployer_sa.email}"
}

resource "google_iam_workload_identity_pool" "github" {
  project                   = var.project_id
  workload_identity_pool_id = "${var.name_prefix}-gh-pool"
  display_name              = "GitHub Actions WIF Pool (${var.environment_name})"
  description               = "OIDC Workload Identity Pool restricted to repository and environment claims."
}

resource "google_iam_workload_identity_pool_provider" "github" {
  project                            = var.project_id
  workload_identity_pool_id          = google_iam_workload_identity_pool.github.workload_identity_pool_id
  workload_identity_pool_provider_id = "${var.name_prefix}-gh-oidc"
  display_name                       = "GitHub OIDC Provider (${var.environment_name})"
  description                        = "Validates GitHub OIDC repository_owner, repository, and environment."

  attribute_mapping = {
    "google.subject"             = "assertion.sub"
    "attribute.actor"            = "assertion.actor"
    "attribute.repository"       = "assertion.repository"
    "attribute.repository_owner" = "assertion.repository_owner"
    "attribute.environment"      = "assertion.environment"
    "attribute.ref"              = "assertion.ref"
  }

  attribute_condition = "assertion.sub == 'repo:${var.github_repository_owner}/${var.github_repository_name}:environment:${var.github_environment_name}' && assertion.repository_owner == '${var.github_repository_owner}' && assertion.repository == '${var.github_repository}' && assertion.environment == '${var.github_environment_name}'"

  oidc {
    issuer_uri = "https://token.actions.githubusercontent.com"
  }
}

resource "google_service_account_iam_member" "wif_deployer_binding" {
  service_account_id = google_service_account.deployer_sa.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "principal://iam.googleapis.com/${google_iam_workload_identity_pool.github.name}/subject/repo:${var.github_repository}:environment:${var.github_environment_name}"
}

resource "google_org_policy_policy" "disable_sa_key_creation" {
  count = var.enable_org_policies ? 1 : 0

  name   = "projects/${var.project_id}/policies/iam.disableServiceAccountKeyCreation"
  parent = "projects/${var.project_id}"

  spec {
    rules {
      enforce = "TRUE"
    }
  }
}

resource "google_org_policy_policy" "disable_sa_key_upload" {
  count = var.enable_org_policies ? 1 : 0

  name   = "projects/${var.project_id}/policies/iam.disableServiceAccountKeyUpload"
  parent = "projects/${var.project_id}"

  spec {
    rules {
      enforce = "TRUE"
    }
  }
}
