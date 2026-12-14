# Non-sensitive outputs required to configure GitHub Actions repository secrets
output "wif_provider_resource_name" {
  description = "Full resource name for the GCP_WIF_PROVIDER secret in GitHub Actions."
  value       = google_iam_workload_identity_pool_provider.github_provider.name
}

output "github_deployer_service_account" {
  description = "Service account email for the GCP_DEPLOYER_SA secret in GitHub Actions."
  value       = google_service_account.github_deployer.email
}

output "kms_fpe_key_id" {
  description = "Resource ID of the Cloud KMS key used for DLP FPE pseudonymization."
  value       = google_kms_crypto_key.fpe_key.id
}

# Sensitive cryptographic outputs formatted for local .env injection
output "dlp_wrapped_key_b64" {
  description = "Base64-encoded KMS-wrapped AES-256 key for Cloud DLP FPE."
  value       = google_kms_secret_ciphertext.fpe_wrapped.ciphertext
  sensitive   = true
}

output "operator_jwt_private_key_oneline" {
  description = "Single-line PEM private key for signing operator JWT assertions."
  value       = replace(trimspace(tls_private_key.operator_jwt.private_key_pem), "\n", "\\n")
  sensitive   = true
}

output "operator_jwt_public_key_oneline" {
  description = "Single-line PEM public key for verifying operator JWT assertions."
  value       = replace(trimspace(tls_private_key.operator_jwt.public_key_pem), "\n", "\\n")
  sensitive   = true
}