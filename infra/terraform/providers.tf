provider "google" {
  project = var.project_id
  region  = var.region
}

locals {
  common_labels = {
    project     = "iberiafibra-copilot"
    environment = var.environment
    managed-by  = "terraform"
  }
}