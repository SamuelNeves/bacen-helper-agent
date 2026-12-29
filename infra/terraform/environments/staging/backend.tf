terraform {
  backend "gcs" {
    prefix       = "bacen-helper-agent/staging/terraform/state"
    use_lockfile = true
  }
}
