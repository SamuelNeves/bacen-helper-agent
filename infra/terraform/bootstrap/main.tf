data "google_project" "current" {
  project_id = var.project_id
}

resource "google_project_service" "bootstrap_apis" {
  for_each = toset([
    "cloudkms.googleapis.com",
    "iam.googleapis.com",
    "iamcredentials.googleapis.com",
    "storage.googleapis.com",
    "sts.googleapis.com",
  ])

  project            = var.project_id
  service            = each.value
  disable_on_destroy = false
}

resource "google_kms_key_ring" "tfstate" {
  project  = var.project_id
  name     = "bacen-helper-tfstate-${var.environment_name}-kr"
  location = var.region

  depends_on = [google_project_service.bootstrap_apis]
}

resource "google_kms_crypto_key" "tfstate" {
  name                       = "tfstate-cmek"
  key_ring                   = google_kms_key_ring.tfstate.id
  purpose                    = "ENCRYPT_DECRYPT"
  rotation_period            = "7776000s"
  destroy_scheduled_duration = "2592000s"

  version_template {
    algorithm        = "GOOGLE_SYMMETRIC_ENCRYPTION"
    protection_level = "SOFTWARE"
  }

  lifecycle {
    prevent_destroy = true
  }
}

resource "google_kms_crypto_key_iam_member" "gcs_service_agent" {
  crypto_key_id = google_kms_crypto_key.tfstate.id
  role          = "roles/cloudkms.cryptoKeyEncrypterDecrypter"
  member        = "serviceAccount:service-${data.google_project.current.number}@gs-project-accounts.iam.gserviceaccount.com"
}

resource "google_storage_bucket" "tfstate" {
  project                     = var.project_id
  name                        = var.state_bucket_name
  location                    = var.region
  storage_class               = "STANDARD"
  force_destroy               = false
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"

  versioning {
    enabled = true
  }

  encryption {
    default_kms_key_name = google_kms_crypto_key.tfstate.id
  }

  logging {
    log_bucket        = var.access_logs_bucket_name
    log_object_prefix = "tfstate-access-logs/${var.environment_name}/"
  }

  lifecycle_rule {
    action {
      type = "Delete"
    }
    condition {
      num_newer_versions = 30
      with_state         = "ARCHIVED"
    }
  }

  labels = {
    app         = "bacen-helper-agent"
    environment = var.environment_name
    managed_by  = "terraform-bootstrap"
  }

  depends_on = [google_kms_crypto_key_iam_member.gcs_service_agent]
}

resource "google_service_account" "bootstrap_deployer" {
  project      = var.project_id
  account_id   = "bacen-ci-deployer-${var.environment_name}"
  display_name = "BACEN Helper Agent CI Deployer (${var.environment_name})"
  description  = "Keyless WIF deployer service account for ${var.environment_name}."

  depends_on = [google_project_service.bootstrap_apis]
}

resource "google_storage_bucket_iam_member" "deployer_state_access" {
  bucket = google_storage_bucket.tfstate.name
  role   = "roles/storage.objectAdmin"
  member = "serviceAccount:${google_service_account.bootstrap_deployer.email}"
}

resource "google_storage_bucket_iam_member" "breakglass_state_access" {
  bucket = google_storage_bucket.tfstate.name
  role   = "roles/storage.objectAdmin"
  member = "group:${var.breakglass_admin_group}"
}

resource "google_iam_workload_identity_pool" "github" {
  project                   = var.project_id
  workload_identity_pool_id = "github-actions-${var.environment_name}"
  display_name              = "GitHub Actions Pool (${var.environment_name})"
  description               = "OIDC pool for keyless GitHub Actions deployment into ${var.environment_name}."

  depends_on = [google_project_service.bootstrap_apis]
}

resource "google_iam_workload_identity_pool_provider" "github" {
  project                            = var.project_id
  workload_identity_pool_id          = google_iam_workload_identity_pool.github.workload_identity_pool_id
  workload_identity_pool_provider_id = "github-oidc-${var.environment_name}"
  display_name                       = "GitHub OIDC Provider (${var.environment_name})"
  description                        = "Repository and protected-environment scoped OIDC provider."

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

resource "google_service_account_iam_member" "wif_impersonation" {
  service_account_id = google_service_account.bootstrap_deployer.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "principal://iam.googleapis.com/${google_iam_workload_identity_pool.github.name}/subject/repo:${var.github_repository}:environment:${var.github_environment_name}"
}
