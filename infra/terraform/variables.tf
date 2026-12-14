variable "project_id" {
  description = "Target Google Cloud Project ID."
  type        = string

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{4,28}[a-z0-9]$", var.project_id))
    error_message = "The project_id must be 6-30 lowercase letters, digits, or hyphens, starting with a letter."
  }
}

variable "environment" {
  description = "Deployment environment identifier (e.g., mvp, staging, prod)."
  type        = string
  default     = "mvp"
}

variable "region" {
  description = "Primary GCP region for compute, queues, and Artifact Registry."
  type        = string
  default     = "europe-west1"
}

variable "firestore_location" {
  description = "Multi-region location for Firestore Native (eur3 qualifies for Always Free tier)."
  type        = string
  default     = "eur3"
}

variable "model_armor_location" {
  description = "GCP region where Model Armor endpoints are provisioned (europe-west4 for EU)."
  type        = string
  default     = "europe-west4"
}

variable "github_repo" {
  description = "GitHub repository in 'owner/repo' format authorized via Workload Identity Federation."
  type        = string

  validation {
    condition     = can(regex("^[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+$", var.github_repo))
    error_message = "The github_repo must follow the 'owner/repository' format."
  }
}