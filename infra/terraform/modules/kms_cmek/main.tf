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
  primary_cmek_domains = {
    storage           = "serviceAccount:service-${var.project_number}@gs-project-accounts.iam.gserviceaccount.com"
    bigquery          = "serviceAccount:bq-${var.project_number}@bigquery-encryption.iam.gserviceaccount.com"
    artifact_registry = "serviceAccount:service-${var.project_number}@gcp-sa-artifactregistry.iam.gserviceaccount.com"
    logging           = "serviceAccount:service-${var.project_number}@gcp-sa-logging.iam.gserviceaccount.com"
    database          = "serviceAccount:service-${var.project_number}@gcp-sa-firestore.iam.gserviceaccount.com"
    secret_manager    = "serviceAccount:service-${var.project_number}@gcp-sa-secretmanager.iam.gserviceaccount.com"
    cloud_run         = "serviceAccount:service-${var.project_number}@serverless-robot-prod.iam.gserviceaccount.com"
  }

  ai_key_ring_id = var.ai_region == var.region ? google_kms_key_ring.primary.id : google_kms_key_ring.ai_regional[0].id
}

resource "google_kms_key_ring" "primary" {
  project  = var.project_id
  name     = "${var.name_prefix}-primary-kr"
  location = var.region
}

resource "google_kms_key_ring" "ai_regional" {
  count = var.ai_region == var.region ? 0 : 1

  project  = var.project_id
  name     = "${var.name_prefix}-ai-kr"
  location = var.ai_region
}

resource "google_kms_crypto_key" "primary_cmek" {
  for_each = local.primary_cmek_domains

  name                       = "${var.name_prefix}-${replace(each.key, "_", "-")}-cmek"
  key_ring                   = google_kms_key_ring.primary.id
  purpose                    = "ENCRYPT_DECRYPT"
  rotation_period            = "7776000s"
  destroy_scheduled_duration = "2592000s"

  version_template {
    algorithm        = "GOOGLE_SYMMETRIC_ENCRYPTION"
    protection_level = var.kms_protection_level
  }

  labels = merge(var.common_labels, {
    cmek_domain = each.key
  })

  lifecycle {
    prevent_destroy = true
  }
}

resource "google_kms_crypto_key_iam_member" "primary_service_agents" {
  for_each = local.primary_cmek_domains

  crypto_key_id = google_kms_crypto_key.primary_cmek[each.key].id
  role          = "roles/cloudkms.cryptoKeyEncrypterDecrypter"
  member        = each.value
}

resource "google_kms_crypto_key" "vertex_ai_cmek" {
  name                       = "${var.name_prefix}-vertex-ai-cmek"
  key_ring                   = local.ai_key_ring_id
  purpose                    = "ENCRYPT_DECRYPT"
  rotation_period            = "7776000s"
  destroy_scheduled_duration = "2592000s"

  version_template {
    algorithm        = "GOOGLE_SYMMETRIC_ENCRYPTION"
    protection_level = var.kms_protection_level
  }

  labels = merge(var.common_labels, {
    cmek_domain = "vertex_ai"
  })

  lifecycle {
    prevent_destroy = true
  }
}

resource "google_kms_crypto_key_iam_member" "vertex_ai_service_agent" {
  crypto_key_id = google_kms_crypto_key.vertex_ai_cmek.id
  role          = "roles/cloudkms.cryptoKeyEncrypterDecrypter"
  member        = "serviceAccount:service-${var.project_number}@gcp-sa-aiplatform.iam.gserviceaccount.com"
}

resource "google_kms_crypto_key" "binauthz_signing" {
  name                       = "${var.name_prefix}-binauthz-signer"
  key_ring                   = google_kms_key_ring.primary.id
  purpose                    = "ASYMMETRIC_SIGN"
  destroy_scheduled_duration = "2592000s"

  version_template {
    algorithm        = "RSA_SIGN_PKCS1_4096_SHA512"
    protection_level = var.kms_protection_level
  }

  labels = merge(var.common_labels, {
    cmek_domain = "binauthz_attestor"
  })

  lifecycle {
    prevent_destroy = true
  }
}
