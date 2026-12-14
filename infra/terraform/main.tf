# Container registry with automated retention policy to stay within the 0.5 GB Always Free tier
resource "google_artifact_registry_repository" "services" {
  location      = var.region
  repository_id = "copilot-services"
  description   = "Docker images for IberiaFibra Copilot microservices"
  format        = "DOCKER"
  labels        = local.common_labels

  cleanup_policies {
    id     = "keep-last-two"
    action = "KEEP"

    most_recent_versions {
      keep_count = 2
    }
  }

  depends_on = [google_project_service.enabled_apis]
}

# Operational session and state store (eur3 default database qualifies for Always Free tier)
resource "google_firestore_database" "default" {
  name        = "(default)"
  location_id = var.firestore_location
  type        = "FIRESTORE_NATIVE"

  depends_on = [google_project_service.enabled_apis]
}

# Event-driven topics for Zero-ACW post-call processing and asynchronous trace auditing
resource "google_pubsub_topic" "call_events" {
  name   = "call-events"
  labels = local.common_labels

  depends_on = [google_project_service.enabled_apis]
}

resource "google_pubsub_topic" "eval_traces" {
  name   = "eval-traces"
  labels = local.common_labels

  depends_on = [google_project_service.enabled_apis]
}

# Delayed task queue for 24-hour verified First Contact Resolution (FCR) checks and GDPR cleanup
resource "google_cloud_tasks_queue" "post_call_followups" {
  name     = "post-call-followups"
  location = var.region

  rate_limits {
    max_dispatches_per_second = 5
  }

  retry_config {
    max_attempts = 5
    min_backoff  = "10s"
  }

  depends_on = [google_project_service.enabled_apis]
}