terraform {
  backend "gcs" {
    prefix       = "bacen-helper-agent/prod/terraform/state"
    use_lockfile = true
  }
}
