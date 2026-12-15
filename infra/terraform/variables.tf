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

variable "gemini_api_key" {
  description = "Google AI Studio API key for Gemini Live API and ADK orchestrator (MVP synthetic data)."
  type        = string
  sensitive   = true
  default     = ""
}

variable "sf_my_domain" {
  description = "Salesforce My Domain host (e.g., your-org-dev-ed.develop.my.salesforce.com)."
  type        = string
  default     = ""
}

variable "sf_agent_id" {
  description = "Salesforce Agentforce ExternalCopilot Agent ID (0Xx...)."
  type        = string
  default     = ""
}

variable "sf_client_id" {
  description = "Salesforce External Client App Consumer Key."
  type        = string
  sensitive   = true
  default     = ""
}

variable "sf_client_secret" {
  description = "Salesforce External Client App Consumer Secret."
  type        = string
  sensitive   = true
  default     = ""
}

variable "grafana_otlp_endpoint" {
  description = "Grafana Cloud OTLP HTTP endpoint (e.g., https://otlp-gateway-prod-eu-west-2.grafana.net/otlp)."
  type        = string
  default     = ""
}

variable "grafana_otlp_auth" {
  description = "Basic auth header value for Grafana Cloud OTLP (Basic <base64>)."
  type        = string
  sensitive   = true
  default     = ""
}

variable "demo_warm_instances" {
  description = "Minimum warm Cloud Run instances (set to 1 during live demos to eliminate cold starts, 0 when idle)."
  type        = number
  default     = 1

  validation {
    condition     = var.demo_warm_instances >= 0 && var.demo_warm_instances <= 2
    error_message = "demo_warm_instances must be between 0 and 2."
  }
}

variable "gemini_live_model" {
  description = "Gemini Live API model identifier for Tactical Delegation."
  type        = string
  default     = "gemini-3.8-live"
}

variable "adk_model" {
  description = "Gemini model identifier for the Google ADK orchestrator."
  type        = string
  default     = "gemini-3.8-flash"
}