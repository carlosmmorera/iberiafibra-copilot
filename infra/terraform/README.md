# IberiaFibra Copilot — Google Cloud Infrastructure (Terraform)

This directory provisions the foundational Google Cloud Platform (GCP) infrastructure for **IberiaFibra Tactical Copilot** using Infrastructure as Code (IaC).

## Provisioned Resources

* **API Management (`apis.tf`):** Declaratively enables all required GCP APIs (`run`, `artifactregistry`, `firestore`, `pubsub`, `cloudtasks`, `dlp`, `cloudkms`, `modelarmor`, `secretmanager`, `aiplatform`, `iam`, `cloudtrace`).
* **Core Platform (`main.tf`):**
  * **Artifact Registry:** Docker repository with a retention policy keeping the 2 most recent image versions (fits within the 0.5 GB Always Free limit).
  * **Firestore Native:** Default database in `eur3` for operational session state.
  * **Pub/Sub & Cloud Tasks:** Event topics (`call-events`, `eval-traces`) and delayed queue (`post-call-followups`) for Zero-ACW processing and 24-hour FCR verification.
* **Security & Cryptography (`security.tf`):**
  * **Cloud KMS & Envelope Encryption:** Software-backed symmetric key with 90-day rotation wrapping an AES-256 key for Cloud DLP Format-Preserving Encryption (FPE).
  * **Asymmetric JWT Keys:** RSA-2048 key pair for signing internal operator assertions (`RS256`).
  * **Secret Manager:** Securely stores the wrapped DLP key and RSA key pair.
  * **Model Armor:** Prompt injection, jailbreak, RAI, and malicious URI guardrail template deployed in `europe-west4`.
* **CI/CD Identity (`iam.tf`):** Keyless GitHub Actions authentication via Workload Identity Federation (OIDC) scoped strictly to `var.github_repo`.

## Quick Start

1. Copy the example variables file and fill in your GCP Project ID and GitHub repository:
   ```bash
   cp terraform.tfvars.example terraform.tfvars
   ```
2. Initialize, validate, and apply:
  ```
  terraform init
  terraform plan
  terraform apply
  ```

## Secutiry Notice

Never commit `terraform.tfvars` or `*.tfstate` files to version control, as Terraform state stores generated cryptographic material in plaintext. Both patterns are excluded in the repository `.gitignore`.

---
