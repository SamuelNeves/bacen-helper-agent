variable "project_id" {
  type        = string
  description = "Target GCP project ID for VPC, Cloud Armor, ALB, SWP, and VPC-SC."
}

variable "project_number" {
  type        = string
  description = "Numeric GCP project number protected by the VPC Service Controls perimeter."
}

variable "region" {
  type        = string
  description = "Primary GCP region for subnets, SWP, Cloud NAT, and Serverless NEG."
  default     = "southamerica-east1"
}

variable "name_prefix" {
  type        = string
  description = "Environment-scoped naming prefix for network and perimeter resources."
}

variable "cloud_run_service_name" {
  type        = string
  description = "Deterministic Cloud Run v2 service name targeted by the Serverless NEG."
}

variable "runtime_sa_email" {
  type        = string
  description = "Email of the Cloud Run runtime service account matched by Secure Web Proxy rules."
}

variable "deployer_sa_email" {
  type        = string
  description = "Email of the CI deployer service account permitted by VPC-SC ingress rules."
}

variable "domain_name" {
  type        = string
  description = "Public FQDN fronted by the External Application Load Balancer and managed TLS cert."
}

variable "agent_subnet_cidr" {
  type        = string
  description = "Primary CIDR range for the Cloud Run Direct VPC Egress subnet."
  default     = "10.20.0.0/24"
}

variable "swp_proxy_subnet_cidr" {
  type        = string
  description = "Regional managed proxy-only CIDR range required by Secure Web Proxy."
  default     = "10.20.1.0/24"
}

variable "psc_ip_address" {
  type        = string
  description = "Internal IPv4 address allocated for Private Service Connect Google APIs endpoint."
  default     = "10.20.2.10"
}

variable "allowed_egress_hosts" {
  type        = list(string)
  description = "Strict FQDN allowlist permitted through Secure Web Proxy for runtime SA egress."
  default     = ["www.bcb.gov.br"]
}

variable "swp_certificate_urls" {
  type        = list(string)
  description = "Optional Certificate Manager TLS certificate URLs attached to Secure Web Proxy."
  default     = []
}

variable "rate_limit_requests_per_min" {
  type        = number
  description = "Per-IP requests per minute threshold before Cloud Armor returns HTTP 429."
  default     = 60
}

variable "access_policy_id" {
  type        = string
  description = "Organization Access Context Manager policy ID; empty string skips VPC-SC creation."
  default     = ""
}

variable "vpc_sc_enforcement_mode" {
  type        = string
  description = "VPC Service Controls enforcement mode ('dry_run' for staging, 'enforced' for prod)."
  default     = "dry_run"

  validation {
    condition     = contains(["dry_run", "enforced"], var.vpc_sc_enforcement_mode)
    error_message = "vpc_sc_enforcement_mode must be 'dry_run' or 'enforced'."
  }
}
