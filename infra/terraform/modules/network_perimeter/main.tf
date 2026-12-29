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
  swp_host_clauses = join(" || ", [for h in var.allowed_egress_hosts : "host() == '${h}'"])

  vpc_sc_restricted_services = [
    "aiplatform.googleapis.com",
    "artifactregistry.googleapis.com",
    "bigquery.googleapis.com",
    "cloudkms.googleapis.com",
    "firestore.googleapis.com",
    "logging.googleapis.com",
    "secretmanager.googleapis.com",
    "sqladmin.googleapis.com",
    "storage.googleapis.com",
  ]
}

resource "google_compute_network" "vpc" {
  project                 = var.project_id
  name                    = "${var.name_prefix}-vpc"
  auto_create_subnetworks = false
  routing_mode            = "REGIONAL"
}

resource "google_compute_subnetwork" "agent_subnet" {
  project                  = var.project_id
  name                     = "${var.name_prefix}-agent-subnet"
  region                   = var.region
  network                  = google_compute_network.vpc.id
  ip_cidr_range            = var.agent_subnet_cidr
  private_ip_google_access = true

  log_config {
    aggregation_interval = "INTERVAL_5_SEC"
    flow_sampling        = 0.5
    metadata             = "INCLUDE_ALL_METADATA"
  }
}

resource "google_compute_subnetwork" "swp_proxy_subnet" {
  project       = var.project_id
  name          = "${var.name_prefix}-swp-proxy-subnet"
  region        = var.region
  network       = google_compute_network.vpc.id
  ip_cidr_range = var.swp_proxy_subnet_cidr
  purpose       = "REGIONAL_MANAGED_PROXY"
  role          = "ACTIVE"
}

resource "google_compute_address" "swp_ip" {
  project      = var.project_id
  name         = "${var.name_prefix}-swp-ip"
  region       = var.region
  subnetwork   = google_compute_subnetwork.agent_subnet.id
  address_type = "INTERNAL"
  purpose      = "GCE_ENDPOINT"
}

resource "google_compute_global_address" "psc_googleapis_ip" {
  project      = var.project_id
  name         = "${var.name_prefix}-psc-googleapis"
  purpose      = "PRIVATE_SERVICE_CONNECT"
  address_type = "INTERNAL"
  network      = google_compute_network.vpc.id
  address      = var.psc_ip_address
}

resource "google_compute_global_forwarding_rule" "psc_googleapis" {
  project               = var.project_id
  name                  = "${replace(var.name_prefix, "-", "")}pscapi"
  target                = "vpc-sc"
  network               = google_compute_network.vpc.id
  ip_address            = google_compute_global_address.psc_googleapis_ip.id
  load_balancing_scheme = ""
}

resource "google_compute_firewall" "deny_all_egress" {
  project            = var.project_id
  name               = "${var.name_prefix}-deny-all-egress"
  network            = google_compute_network.vpc.id
  direction          = "EGRESS"
  priority           = 65534
  destination_ranges = ["0.0.0.0/0"]

  deny {
    protocol = "all"
  }

  log_config {
    metadata = "INCLUDE_ALL_METADATA"
  }
}

resource "google_compute_firewall" "allow_psc_and_swp_egress" {
  project   = var.project_id
  name      = "${var.name_prefix}-allow-psc-swp-egress"
  network   = google_compute_network.vpc.id
  direction = "EGRESS"
  priority  = 1000
  destination_ranges = [
    "${var.psc_ip_address}/32",
    "${google_compute_address.swp_ip.address}/32",
  ]

  allow {
    protocol = "tcp"
    ports    = ["443"]
  }

  log_config {
    metadata = "INCLUDE_ALL_METADATA"
  }
}

resource "google_network_security_gateway_security_policy" "swp_policy" {
  project     = var.project_id
  location    = var.region
  name        = "${var.name_prefix}-swp-policy"
  description = "SA-bound zero-trust FQDN egress allowlist for BACEN Normativos API."
}

resource "google_network_security_gateway_security_policy_rule" "allow_bcb_egress" {
  project                 = var.project_id
  location                = var.region
  gateway_security_policy = google_network_security_gateway_security_policy.swp_policy.name
  name                    = "allow-bcb-normativos"
  description             = "Allow runtime SA outbound HTTPS solely to authorized BCB hosts."
  enabled                 = true
  priority                = 100
  basic_profile           = "ALLOW"
  session_matcher         = "source.matchServiceAccount('${var.runtime_sa_email}') && (${local.swp_host_clauses})"
}

resource "google_network_services_gateway" "swp" {
  project                              = var.project_id
  location                             = var.region
  name                                 = "${var.name_prefix}-swp"
  type                                 = "SECURE_WEB_GATEWAY"
  ports                                = [443]
  network                              = google_compute_network.vpc.id
  subnetwork                           = google_compute_subnetwork.agent_subnet.id
  gateway_security_policy              = google_network_security_gateway_security_policy.swp_policy.id
  scope                                = "${var.name_prefix}-swp"
  addresses                            = [google_compute_address.swp_ip.address]
  certificate_urls                     = var.swp_certificate_urls
  delete_swg_autogen_router_on_destroy = true

  depends_on = [google_compute_subnetwork.swp_proxy_subnet]
}

resource "google_compute_router" "nat_router" {
  project = var.project_id
  name    = "${var.name_prefix}-nat-router"
  region  = var.region
  network = google_compute_network.vpc.id
}

resource "google_compute_address" "nat_static_ip" {
  project      = var.project_id
  name         = "${var.name_prefix}-nat-egress-ip"
  region       = var.region
  address_type = "EXTERNAL"
}

resource "google_compute_router_nat" "egress_nat" {
  project                            = var.project_id
  name                               = "${var.name_prefix}-egress-nat"
  router                             = google_compute_router.nat_router.name
  region                             = var.region
  nat_ip_allocate_option             = "MANUAL_ONLY"
  nat_ips                            = [google_compute_address.nat_static_ip.self_link]
  source_subnetwork_ip_ranges_to_nat = "LIST_OF_SUBNETWORKS"

  subnetwork {
    name                    = google_compute_subnetwork.agent_subnet.id
    source_ip_ranges_to_nat = ["ALL_IP_RANGES"]
  }

  log_config {
    enable = true
    filter = "ALL"
  }
}

resource "google_compute_security_policy" "cloud_armor" {
  project     = var.project_id
  name        = "${var.name_prefix}-cloud-armor"
  description = "Cloud Armor OWASP CRS, Log4j2 mitigation, Adaptive DDoS, and rate-based ban."

  adaptive_protection_config {
    layer_7_ddos_defense_config {
      enable          = true
      rule_visibility = "STANDARD"
    }
  }

  rule {
    action      = "deny(403)"
    priority    = 1000
    description = "Mitigate Log4j2 / CVE canary payloads (CKV_GCP_73)."
    match {
      expr {
        expression = "evaluatePreconfiguredExpr('cve-canary')"
      }
    }
  }

  rule {
    action      = "deny(403)"
    priority    = 1100
    description = "Block SQL injection attacks (OWASP CRS)."
    match {
      expr {
        expression = "evaluatePreconfiguredExpr('sqli-v33-stable')"
      }
    }
  }

  rule {
    action      = "deny(403)"
    priority    = 1200
    description = "Block cross-site scripting attacks (OWASP CRS)."
    match {
      expr {
        expression = "evaluatePreconfiguredExpr('xss-v33-stable')"
      }
    }
  }

  rule {
    action      = "deny(403)"
    priority    = 1300
    description = "Block LFI, RFI, and RCE payloads (OWASP CRS)."
    match {
      expr {
        expression = "evaluatePreconfiguredExpr('lfi-v33-stable') || evaluatePreconfiguredExpr('rfi-v33-stable') || evaluatePreconfiguredExpr('rce-v33-stable')"
      }
    }
  }

  rule {
    action      = "deny(403)"
    priority    = 1400
    description = "Block HTTP protocol attacks (OWASP CRS)."
    match {
      expr {
        expression = "evaluatePreconfiguredExpr('protocolattack-v33-stable')"
      }
    }
  }

  rule {
    action      = "rate_based_ban"
    priority    = 2000
    description = "Per-IP rate limiting and temporary ban for abuse / wallet-exhaustion protection."
    match {
      versioned_expr = "SRC_IPS_V1"
      config {
        src_ip_ranges = ["*"]
      }
    }
    rate_limit_options {
      conform_action   = "allow"
      exceed_action    = "deny(429)"
      enforce_on_key   = "IP"
      ban_duration_sec = 600

      rate_limit_threshold {
        count        = var.rate_limit_requests_per_min
        interval_sec = 60
      }

      ban_threshold {
        count        = var.rate_limit_requests_per_min * 2
        interval_sec = 60
      }
    }
  }

  rule {
    action      = "allow"
    priority    = 2147483647
    description = "Default allow after WAF inspection; IAP enforces OAuth2/OIDC authentication."
    match {
      versioned_expr = "SRC_IPS_V1"
      config {
        src_ip_ranges = ["*"]
      }
    }
  }
}

resource "google_compute_ssl_policy" "restricted_tls" {
  project         = var.project_id
  name            = "${var.name_prefix}-restricted-tls"
  profile         = "RESTRICTED"
  min_tls_version = "TLS_1_2"
}

resource "google_compute_region_network_endpoint_group" "cloud_run_neg" {
  project               = var.project_id
  name                  = "${var.name_prefix}-cloud-run-neg"
  network_endpoint_type = "SERVERLESS"
  region                = var.region

  cloud_run {
    service = var.cloud_run_service_name
  }
}

resource "google_compute_backend_service" "agent_backend" {
  project               = var.project_id
  name                  = "${var.name_prefix}-agent-backend"
  protocol              = "HTTPS"
  load_balancing_scheme = "EXTERNAL_MANAGED"
  security_policy       = google_compute_security_policy.cloud_armor.id

  backend {
    group = google_compute_region_network_endpoint_group.cloud_run_neg.id
  }

  iap {
    enabled = true
  }

  log_config {
    enable      = true
    sample_rate = 1.0
  }
}

resource "google_compute_managed_ssl_certificate" "agent_cert" {
  project = var.project_id
  name    = "${var.name_prefix}-managed-cert"

  managed {
    domains = [var.domain_name]
  }
}

resource "google_compute_url_map" "https_map" {
  project         = var.project_id
  name            = "${var.name_prefix}-https-map"
  default_service = google_compute_backend_service.agent_backend.id
}

resource "google_compute_target_https_proxy" "https_proxy" {
  project          = var.project_id
  name             = "${var.name_prefix}-https-proxy"
  url_map          = google_compute_url_map.https_map.id
  ssl_certificates = [google_compute_managed_ssl_certificate.agent_cert.id]
  ssl_policy       = google_compute_ssl_policy.restricted_tls.id
}

resource "google_compute_global_address" "lb_ip" {
  project = var.project_id
  name    = "${var.name_prefix}-lb-ip"
}

resource "google_compute_global_forwarding_rule" "https_forwarding" {
  project               = var.project_id
  name                  = "${var.name_prefix}-https-rule"
  load_balancing_scheme = "EXTERNAL_MANAGED"
  ip_protocol           = "TCP"
  port_range            = "443"
  ip_address            = google_compute_global_address.lb_ip.id
  target                = google_compute_target_https_proxy.https_proxy.id
}

resource "google_compute_url_map" "http_redirect" {
  project = var.project_id
  name    = "${var.name_prefix}-http-redirect"

  default_url_redirect {
    https_redirect         = true
    redirect_response_code = "MOVED_PERMANENTLY_DEFAULT"
    strip_query            = false
  }
}

resource "google_compute_target_http_proxy" "http_redirect" {
  project = var.project_id
  name    = "${var.name_prefix}-http-redirect-proxy"
  url_map = google_compute_url_map.http_redirect.id
}

resource "google_compute_global_forwarding_rule" "http_redirect" {
  project               = var.project_id
  name                  = "${var.name_prefix}-http-redirect-rule"
  load_balancing_scheme = "EXTERNAL_MANAGED"
  ip_protocol           = "TCP"
  port_range            = "80"
  ip_address            = google_compute_global_address.lb_ip.id
  target                = google_compute_target_http_proxy.http_redirect.id
}

resource "google_access_context_manager_access_level" "authorized_ci" {
  count = var.access_policy_id != "" ? 1 : 0

  parent = "accessPolicies/${var.access_policy_id}"
  name   = "accessPolicies/${var.access_policy_id}/accessLevels/${replace(var.name_prefix, "-", "_")}_ci"
  title  = "${var.name_prefix} Authorized CI Deployer"

  basic {
    conditions {
      members = [
        "serviceAccount:${var.deployer_sa_email}",
      ]
    }
  }
}

resource "google_access_context_manager_service_perimeter" "bacen_perimeter" {
  count = var.access_policy_id != "" ? 1 : 0

  parent                    = "accessPolicies/${var.access_policy_id}"
  name                      = "accessPolicies/${var.access_policy_id}/servicePerimeters/${replace(var.name_prefix, "-", "_")}_perimeter"
  title                     = "${var.name_prefix} VPC-SC Perimeter"
  use_explicit_dry_run_spec = var.vpc_sc_enforcement_mode == "dry_run"

  dynamic "spec" {
    for_each = var.vpc_sc_enforcement_mode == "dry_run" ? [1] : []
    content {
      resources           = ["projects/${var.project_number}"]
      restricted_services = local.vpc_sc_restricted_services
      access_levels       = [google_access_context_manager_access_level.authorized_ci[0].name]

      vpc_accessible_services {
        enable_restriction = true
        allowed_services   = ["RESTRICTED-SERVICES"]
      }

      ingress_policies {
        ingress_from {
          identities = ["serviceAccount:${var.deployer_sa_email}"]
          sources {
            access_level = google_access_context_manager_access_level.authorized_ci[0].name
          }
        }
        ingress_to {
          resources = ["projects/${var.project_number}"]
          operations {
            service_name = "*"
          }
        }
      }
    }
  }

  dynamic "status" {
    for_each = var.vpc_sc_enforcement_mode == "enforced" ? [1] : []
    content {
      resources           = ["projects/${var.project_number}"]
      restricted_services = local.vpc_sc_restricted_services
      access_levels       = [google_access_context_manager_access_level.authorized_ci[0].name]

      vpc_accessible_services {
        enable_restriction = true
        allowed_services   = ["RESTRICTED-SERVICES"]
      }

      ingress_policies {
        ingress_from {
          identities = ["serviceAccount:${var.deployer_sa_email}"]
          sources {
            access_level = google_access_context_manager_access_level.authorized_ci[0].name
          }
        }
        ingress_to {
          resources = ["projects/${var.project_number}"]
          operations {
            service_name = "*"
          }
        }
      }
    }
  }
}
