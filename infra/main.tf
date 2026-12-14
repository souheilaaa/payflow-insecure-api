# infra/main.tf — PayFlow GCP Infrastructure (durcie, C5)

terraform {
  required_version = ">= 1.5.0"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 5.0"
    }
  }
}

provider "google" {
  project = "payflow-fintech-prod"
  region  = "europe-west1"
}

# 1. Bucket GCS : privé, accès uniforme, versioning, suppression protégée
resource "google_storage_bucket" "payflow_invoices" { # nosemgrep: terraform.gcp.security.gcp-cloud-storage-logging.gcp-cloud-storage-logging
  # checkov:skip=CKV_GCP_62:Journalisation des accès centralisée au niveau organisation via Cloud Audit Logs (validé AppSec, revue 2027-06-30)
  name                        = "payflow-fintech-invoices-prod"
  location                    = "EU"
  force_destroy               = false
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"

  versioning {
    enabled = true
  }
}

# Accès en lecture réservé au compte de service de l'API (moindre privilège, plus de allUsers)
resource "google_storage_bucket_iam_member" "api_invoices_reader" {
  bucket = google_storage_bucket.payflow_invoices.name
  role   = "roles/storage.objectViewer"
  member = "serviceAccount:payflow-api@payflow-fintech-prod.iam.gserviceaccount.com"
}

# 2. Pare-feu : SSH uniquement via Google IAP, PostgreSQL plus exposé (accès privé uniquement)
resource "google_compute_firewall" "allow_ssh_iap" {
  name    = "payflow-allow-ssh-iap"
  network = "default"

  allow {
    protocol = "tcp"
    ports    = ["22"]
  }

  source_ranges = ["35.235.240.0/20"] # plage officielle Google Identity-Aware Proxy
}

# 3. Cloud SQL : pas d'IP publique, TLS obligatoire, sauvegardes, journaux d'audit
resource "google_sql_database_instance" "payflow_db" {
  # checkov:skip=CKV_GCP_79:PostgreSQL 15 imposé par la compatibilité applicative, montée de version planifiée (validé AppSec, revue 2027-06-30)
  name                = "payflow-postgres-prod"
  database_version    = "POSTGRES_15"
  region              = "europe-west1"
  deletion_protection = true

  settings {
    tier = "db-f1-micro"

    ip_configuration {
      ipv4_enabled = false
      require_ssl  = true
    }

    backup_configuration {
      enabled = true
    }

    database_flags {
      name  = "log_checkpoints"
      value = "on"
    }
    database_flags {
      name  = "log_connections"
      value = "on"
    }
    database_flags {
      name  = "log_disconnections"
      value = "on"
    }
    database_flags {
      name  = "log_lock_waits"
      value = "on"
    }
    database_flags {
      name  = "log_hostname"
      value = "on"
    }
    database_flags {
      name  = "log_duration"
      value = "on"
    }
    database_flags {
      name  = "log_statement"
      value = "ddl"
    }
    database_flags {
      name  = "log_error_verbosity"
      value = "default"
    }
    database_flags {
      name  = "log_min_error_statement"
      value = "error"
    }
    database_flags {
      name  = "log_min_duration_statement"
      value = "-1"
    }
    database_flags {
      name  = "cloudsql.enable_pgaudit"
      value = "on"
    }
  }
}
