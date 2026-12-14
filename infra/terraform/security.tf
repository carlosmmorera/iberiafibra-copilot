# Cloud KMS & Envelope Encryption for Cloud DLP Format-Preserving Encryption
resource "google_kms_key_ring" "pii_ring" {
  name     = "copilot-pii-ring"
  location = var.region

  depends_on = [google_project_service.enabled_apis]
}

# Software-backed symmetric key (avoids Cloud HSM fixed costs while supporting 90-day rotation)
resource "google_kms_crypto_key" "fpe_key" {
  name            = "fpe-dni-iban-key"
  key_ring        = google_kms_key_ring.pii_ring.id
  rotation_period = "7776000s" # 90 days
  purpose         = "ENCRYPT_DECRYPT"
  labels          = local.common_labels

  version_template {
    algorithm        = "GOOGLE_SYMMETRIC_ENCRYPTION"
    protection_level = "SOFTWARE"
  }
}

# Generate a 32-byte (256-bit) AES key and wrap it via Cloud KMS for CryptoReplaceFfxFpeConfig
resource "random_password" "fpe_raw_key" {
  length  = 32
  special = false
}

resource "google_kms_secret_ciphertext" "fpe_wrapped" {
  crypto_key = google_kms_crypto_key.fpe_key.id
  plaintext  = random_password.fpe_raw_key.result
}

# Asymmetric RSA-2048 Key Pair for Internal Operator JWT Assertions (RS256)
resource "tls_private_key" "operator_jwt" {
  algorithm = "RSA"
  rsa_bits  = 2048
}

# Secret Manager Storage (3 of 6 active secret versions within Always Free)
resource "google_secret_manager_secret" "dlp_wrapped_key" {
  secret_id = "dlp-wrapped-key-b64"
  labels    = local.common_labels

  replication {
    auto {}
  }

  depends_on = [google_project_service.enabled_apis]
}

resource "google_secret_manager_secret_version" "dlp_wrapped_key_v1" {
  secret      = google_secret_manager_secret.dlp_wrapped_key.id
  secret_data = google_kms_secret_ciphertext.fpe_wrapped.ciphertext
}

resource "google_secret_manager_secret" "operator_jwt_private" {
  secret_id = "operator-jwt-private-key"
  labels    = local.common_labels

  replication {
    auto {}
  }

  depends_on = [google_project_service.enabled_apis]
}

resource "google_secret_manager_secret_version" "operator_jwt_private_v1" {
  secret      = google_secret_manager_secret.operator_jwt_private.id
  secret_data = tls_private_key.operator_jwt.private_key_pem
}

resource "google_secret_manager_secret" "operator_jwt_public" {
  secret_id = "operator-jwt-public-key"
  labels    = local.common_labels

  replication {
    auto {}
  }

  depends_on = [google_project_service.enabled_apis]
}

resource "google_secret_manager_secret_version" "operator_jwt_public_v1" {
  secret      = google_secret_manager_secret.operator_jwt_public.id
  secret_data = tls_private_key.operator_jwt.public_key_pem
}

# Google Cloud Model Armor Guardrail Template
resource "google_model_armor_template" "iberiafibra_guardrail" {
  template_id = "iberiafibra-guardrail"
  location    = var.model_armor_location
  labels      = local.common_labels

  filter_config {
    rai_settings {
      rai_filters {
        filter_type      = "HATE_SPEECH"
        confidence_level = "MEDIUM_AND_ABOVE"
      }
      rai_filters {
        filter_type      = "HARASSMENT"
        confidence_level = "MEDIUM_AND_ABOVE"
      }
      rai_filters {
        filter_type      = "DANGEROUS"
        confidence_level = "MEDIUM_AND_ABOVE"
      }
    }

    pi_and_jailbreak_filter_settings {
      filter_enforcement = "ENABLED"
      confidence_level   = "MEDIUM_AND_ABOVE"
    }

    malicious_uri_filter_settings {
      filter_enforcement = "ENABLED"
    }
  }

  template_metadata {
    enforcement_type        = "INSPECT_AND_BLOCK"
    log_template_operations = true
    log_sanitize_operations = false

    multi_language_detection {
      enable_multi_language_detection = true
    }
  }

  depends_on = [google_project_service.enabled_apis]
}

# Secret Manager Storage 
resource "google_secret_manager_secret" "gemini_api_key" {
  secret_id = "gemini-api-key"
  labels    = local.common_labels

  replication {
    auto {}
  }

  depends_on = [google_project_service.enabled_apis]
}

resource "google_secret_manager_secret_version" "gemini_api_key_v1" {
  count       = var.gemini_api_key != "" ? 1 : 0
  secret      = google_secret_manager_secret.gemini_api_key.id
  secret_data = var.gemini_api_key
}

resource "google_secret_manager_secret" "sf_client_id" {
  secret_id = "sf-client-id"
  labels    = local.common_labels

  replication {
    auto {}
  }

  depends_on = [google_project_service.enabled_apis]
}

resource "google_secret_manager_secret_version" "sf_client_id_v1" {
  count       = var.sf_client_id != "" ? 1 : 0
  secret      = google_secret_manager_secret.sf_client_id.id
  secret_data = var.sf_client_id
}

resource "google_secret_manager_secret" "sf_client_secret" {
  secret_id = "sf-client-secret"
  labels    = local.common_labels

  replication {
    auto {}
  }

  depends_on = [google_project_service.enabled_apis]
}

resource "google_secret_manager_secret_version" "sf_client_secret_v1" {
  count       = var.sf_client_secret != "" ? 1 : 0
  secret      = google_secret_manager_secret.sf_client_secret.id
  secret_data = var.sf_client_secret
}