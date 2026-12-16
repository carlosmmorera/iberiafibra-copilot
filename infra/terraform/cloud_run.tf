resource "google_service_account" "copilot_runtime" {
  account_id   = "copilot-runtime-sa"
  display_name = "IberiaFibra Copilot Runtime SA"

  depends_on = [google_project_service.enabled_apis]
}

resource "google_project_iam_member" "runtime_roles" {
  for_each = toset([
    "roles/secretmanager.secretAccessor",
    "roles/cloudkms.cryptoKeyEncrypterDecrypter",
    "roles/dlp.user",
    "roles/pubsub.publisher",
    "roles/cloudtasks.enqueuer",
    "roles/modelarmor.user",
    "roles/datastore.user",
    "roles/run.invoker",
  ])

  project = var.project_id
  role    = each.value
  member  = "serviceAccount:${google_service_account.copilot_runtime.email}"
}

resource "google_service_account_iam_member" "runtime_self_act_as" {
  service_account_id = google_service_account.copilot_runtime.name
  role               = "roles/iam.serviceAccountUser"
  member             = "serviceAccount:${google_service_account.copilot_runtime.email}"
}

resource "google_service_account" "pubsub_invoker" {
  account_id   = "pubsub-push-invoker"
  display_name = "Pub/Sub Push OIDC Invoker"

  depends_on = [google_project_service.enabled_apis]
}

resource "google_project_iam_member" "pubsub_invoker_run" {
  project = var.project_id
  role    = "roles/run.invoker"
  member  = "serviceAccount:${google_service_account.pubsub_invoker.email}"
}

locals {
  bootstrap_image = "us-docker.pkg.dev/cloudrun/container/hello"
}

# 1. FastMCP Tool Suite (network, billing, knowledge, crm-bridge)
resource "google_cloud_run_v2_service" "mcp_servers" {
  name     = "mcp-servers"
  location = var.region
  ingress  = "INGRESS_TRAFFIC_ALL"
  labels   = local.common_labels

  template {
    service_account = google_service_account.copilot_runtime.email
    timeout         = "120s"

    scaling {
      min_instance_count = var.demo_warm_instances
      max_instance_count = 2
    }

    containers {
      image = local.bootstrap_image

      resources {
        limits = {
          cpu    = "1000m"
          memory = "1Gi"
        }
        cpu_idle          = false
        startup_cpu_boost = true
      }

      env {
        name  = "GOOGLE_CLOUD_PROJECT"
        value = var.project_id
      }
      env {
        name  = "GCP_REGION"
        value = var.region
      }
      env {
        name  = "ENABLE_REMOTE_DLP"
        value = "true"
      }
      env {
        name  = "KMS_FPE_KEY"
        value = google_kms_crypto_key.fpe_key.id
      }
      env {
        name = "DLP_WRAPPED_KEY_B64"
        value_source {
          secret_key_ref {
            secret  = google_secret_manager_secret.dlp_wrapped_key.secret_id
            version = "latest"
          }
        }
      }
      env {
        name = "OPERATOR_JWT_PUBLIC_KEY"
        value_source {
          secret_key_ref {
            secret  = google_secret_manager_secret.operator_jwt_public.secret_id
            version = "latest"
          }
        }
      }
      env {
        name  = "SF_MY_DOMAIN"
        value = var.sf_my_domain
      }
      env {
        name  = "SF_AGENT_ID"
        value = var.sf_agent_id
      }
      env {
        name  = "GRAFANA_OTLP_ENDPOINT"
        value = var.grafana_otlp_endpoint
      }
      env {
        name  = "GRAFANA_OTLP_AUTH"
        value = var.grafana_otlp_auth
      }

      dynamic "env" {
        for_each = var.sf_client_id != "" ? [1] : []
        content {
          name = "SF_CLIENT_ID"
          value_source {
            secret_key_ref {
              secret  = google_secret_manager_secret.sf_client_id.secret_id
              version = "latest"
            }
          }
        }
      }

      dynamic "env" {
        for_each = var.sf_client_secret != "" ? [1] : []
        content {
          name = "SF_CLIENT_SECRET"
          value_source {
            secret_key_ref {
              secret  = google_secret_manager_secret.sf_client_secret.secret_id
              version = "latest"
            }
          }
        }
      }
    }
  }

  lifecycle {
    ignore_changes = [
      template[0].containers[0].image,
      client,
      client_version,
    ]
  }

  depends_on = [
    google_project_service.enabled_apis,
    google_secret_manager_secret_version.dlp_wrapped_key_v1,
    google_secret_manager_secret_version.operator_jwt_public_v1,
  ]
}

# 2. LangGraph Specialist Subagent (A2A v1.0)
resource "google_cloud_run_v2_service" "specialist_langgraph" {
  name     = "specialist-langgraph"
  location = var.region
  ingress  = "INGRESS_TRAFFIC_ALL"
  labels   = local.common_labels

  template {
    service_account = google_service_account.copilot_runtime.email
    timeout         = "120s"

    scaling {
      min_instance_count = var.demo_warm_instances
      max_instance_count = 1
    }

    containers {
      image = local.bootstrap_image

      resources {
        limits = {
          cpu    = "1000m"
          memory = "1Gi"
        }
        cpu_idle          = false
        startup_cpu_boost = true
      }

      env {
        name  = "GOOGLE_CLOUD_PROJECT"
        value = var.project_id
      }
      env {
        name  = "GCP_REGION"
        value = var.region
      }
      env {
        name  = "USE_GCP_IAM_TOKENS"
        value = "true"
      }
      env {
        name  = "MCP_BILLING_CRM_URL"
        value = google_cloud_run_v2_service.mcp_servers.uri
      }
      env {
        name  = "GRAFANA_OTLP_ENDPOINT"
        value = var.grafana_otlp_endpoint
      }
      env {
        name  = "GRAFANA_OTLP_AUTH"
        value = var.grafana_otlp_auth
      }
      env {
        name = "OPERATOR_JWT_PUBLIC_KEY"
        value_source {
          secret_key_ref {
            secret  = google_secret_manager_secret.operator_jwt_public.secret_id
            version = "latest"
          }
        }
      }
    }
  }

  lifecycle {
    ignore_changes = [
      template[0].containers[0].image,
      client,
      client_version,
    ]
  }

  depends_on = [
    google_project_service.enabled_apis,
    google_secret_manager_secret_version.operator_jwt_public_v1,
  ]
}

# 3. Google ADK 2.15+ Tactical Orchestrator
resource "google_cloud_run_v2_service" "orchestrator_adk" {
  name     = "orchestrator-adk"
  location = var.region
  ingress  = "INGRESS_TRAFFIC_ALL"
  labels   = local.common_labels

  template {
    service_account = google_service_account.copilot_runtime.email
    timeout         = "180s"

    scaling {
      min_instance_count = var.demo_warm_instances
      max_instance_count = 2
    }

    containers {
      image = local.bootstrap_image

      resources {
        limits = {
          cpu    = "1000m"
          memory = "1Gi"
        }
        cpu_idle          = false
        startup_cpu_boost = true
      }

      env {
        name  = "GOOGLE_CLOUD_PROJECT"
        value = var.project_id
      }
      env {
        name  = "GCP_REGION"
        value = var.region
      }
      env {
        name  = "GOOGLE_GENAI_USE_VERTEXAI"
        value = "false"
      }
      env {
        name  = "ADK_MODEL"
        value = var.adk_model
      }
      env {
        name  = "USE_GCP_IAM_TOKENS"
        value = "true"
      }
      env {
        name  = "MCP_BILLING_CRM_URL"
        value = google_cloud_run_v2_service.mcp_servers.uri
      }
      env {
        name  = "LANGGRAPH_A2A_URL"
        value = google_cloud_run_v2_service.specialist_langgraph.uri
      }
      env {
        name  = "GRAFANA_OTLP_ENDPOINT"
        value = var.grafana_otlp_endpoint
      }
      env {
        name  = "GRAFANA_OTLP_AUTH"
        value = var.grafana_otlp_auth
      }
      env {
        name = "GEMINI_API_KEY"
        value_source {
          secret_key_ref {
            secret  = google_secret_manager_secret.gemini_api_key.secret_id
            version = "latest"
          }
        }
      }
    }
  }

  lifecycle {
    ignore_changes = [
      template[0].containers[0].image,
      client,
      client_version,
    ]
  }

  depends_on = [
    google_project_service.enabled_apis,
    google_secret_manager_secret_version.gemini_api_key_v1,
  ]
}

# 4. Async Workers (Zero-ACW Pub/Sub + 24h FCR Cloud Tasks)
resource "google_cloud_run_v2_service" "async_workers" {
  name     = "async-workers"
  location = var.region
  ingress  = "INGRESS_TRAFFIC_ALL"
  labels   = local.common_labels

  template {
    service_account = google_service_account.copilot_runtime.email
    timeout         = "120s"

    scaling {
      min_instance_count = 0
      max_instance_count = 2
    }

    containers {
      image = local.bootstrap_image

      resources {
        limits = {
          cpu    = "1000m"
          memory = "512Mi"
        }
        startup_cpu_boost = true
      }

      env {
        name  = "GOOGLE_CLOUD_PROJECT"
        value = var.project_id
      }
      env {
        name  = "GCP_REGION"
        value = var.region
      }
      env {
        name  = "USE_GCP_IAM_TOKENS"
        value = "true"
      }
      env {
        name  = "MCP_BILLING_CRM_URL"
        value = google_cloud_run_v2_service.mcp_servers.uri
      }
      env {
        name  = "CLOUD_TASKS_FCR_QUEUE"
        value = google_cloud_tasks_queue.post_call_followups.name
      }
      env {
        name  = "CLOUD_TASKS_OIDC_SA_EMAIL"
        value = google_service_account.copilot_runtime.email
      }
      env {
        name = "OPERATOR_JWT_PRIVATE_KEY"
        value_source {
          secret_key_ref {
            secret  = google_secret_manager_secret.operator_jwt_private.secret_id
            version = "latest"
          }
        }
      }
      env {
        name = "OPERATOR_JWT_PUBLIC_KEY"
        value_source {
          secret_key_ref {
            secret  = google_secret_manager_secret.operator_jwt_public.secret_id
            version = "latest"
          }
        }
      }
      env {
        name  = "GRAFANA_OTLP_ENDPOINT"
        value = var.grafana_otlp_endpoint
      }
      env {
        name  = "GRAFANA_OTLP_AUTH"
        value = var.grafana_otlp_auth
      }
    }
  }

  lifecycle {
    ignore_changes = [
      template[0].containers[0].image,
      client,
      client_version,
    ]
  }

  depends_on = [
    google_project_service.enabled_apis,
    google_secret_manager_secret_version.operator_jwt_private_v1,
    google_secret_manager_secret_version.operator_jwt_public_v1,
  ]
}

# 5. Voice BFF WebSocket Proxy
resource "google_cloud_run_v2_service" "voice_bff" {
  name     = "voice-bff"
  location = var.region
  ingress  = "INGRESS_TRAFFIC_ALL"
  labels   = local.common_labels

  template {
    service_account = google_service_account.copilot_runtime.email
    timeout         = "3600s"

    scaling {
      min_instance_count = var.demo_warm_instances
      max_instance_count = 2
    }

    containers {
      image = local.bootstrap_image

      resources {
        limits = {
          cpu    = "1000m"
          memory = "1Gi"
        }
        cpu_idle          = false
        startup_cpu_boost = true
      }

      env {
        name  = "GOOGLE_CLOUD_PROJECT"
        value = var.project_id
      }
      env {
        name  = "GCP_REGION"
        value = var.region
      }
      env {
        name  = "GOOGLE_GENAI_USE_VERTEXAI"
        value = "false"
      }
      env {
        name  = "ENABLE_LIVE_VOICE"
        value = "true"
      }
      env {
        name  = "GEMINI_LIVE_MODEL"
        value = var.gemini_live_model
      }
      env {
        name  = "USE_GCP_IAM_TOKENS"
        value = "true"
      }
      env {
        name  = "ADK_ORCHESTRATOR_URL"
        value = google_cloud_run_v2_service.orchestrator_adk.uri
      }
      env {
        name  = "ENABLE_MODEL_ARMOR"
        value = "true"
      }
      env {
        name  = "MODEL_ARMOR_LOCATION"
        value = var.model_armor_location
      }
      env {
        name  = "MODEL_ARMOR_TEMPLATE"
        value = google_model_armor_template.iberiafibra_guardrail.template_id
      }
      env {
        name  = "ENABLE_REMOTE_DLP"
        value = "true"
      }
      env {
        name  = "KMS_FPE_KEY"
        value = google_kms_crypto_key.fpe_key.id
      }
      env {
        name  = "ENABLE_PUBSUB"
        value = "true"
      }
      env {
        name = "DLP_WRAPPED_KEY_B64"
        value_source {
          secret_key_ref {
            secret  = google_secret_manager_secret.dlp_wrapped_key.secret_id
            version = "latest"
          }
        }
      }
      env {
        name = "OPERATOR_JWT_PRIVATE_KEY"
        value_source {
          secret_key_ref {
            secret  = google_secret_manager_secret.operator_jwt_private.secret_id
            version = "latest"
          }
        }
      }
      env {
        name = "OPERATOR_JWT_PUBLIC_KEY"
        value_source {
          secret_key_ref {
            secret  = google_secret_manager_secret.operator_jwt_public.secret_id
            version = "latest"
          }
        }
      }
      env {
        name = "GEMINI_API_KEY"
        value_source {
          secret_key_ref {
            secret  = google_secret_manager_secret.gemini_api_key.secret_id
            version = "latest"
          }
        }
      }
      env {
        name  = "GRAFANA_OTLP_ENDPOINT"
        value = var.grafana_otlp_endpoint
      }
      env {
        name  = "GRAFANA_OTLP_AUTH"
        value = var.grafana_otlp_auth
      }
    }
  }

  lifecycle {
    ignore_changes = [
      template[0].containers[0].image,
      client,
      client_version,
    ]
  }

  depends_on = [
    google_project_service.enabled_apis,
    google_secret_manager_secret_version.dlp_wrapped_key_v1,
    google_secret_manager_secret_version.operator_jwt_private_v1,
    google_secret_manager_secret_version.operator_jwt_public_v1,
    google_secret_manager_secret_version.gemini_api_key_v1,
  ]
}

# Push subscription from Pub/Sub to async-workers (/pubsub/call-ended)
resource "google_pubsub_subscription" "call_events_push" {
  name  = "call-events-worker-sub"
  topic = google_pubsub_topic.call_events.id

  ack_deadline_seconds = 60

  push_config {
    push_endpoint = "${google_cloud_run_v2_service.async_workers.uri}/pubsub/call-ended"

    oidc_token {
      service_account_email = google_service_account.pubsub_invoker.email
      audience              = google_cloud_run_v2_service.async_workers.uri
    }
  }
}

# 6. Contact Center Console TypeScript (Nginx static frontend)
resource "google_cloud_run_v2_service" "frontend" {
  name     = "frontend"
  location = var.region
  ingress  = "INGRESS_TRAFFIC_ALL"
  labels   = local.common_labels

  template {
    scaling {
      min_instance_count = 0
      max_instance_count = 2
    }

    containers {
      image = local.bootstrap_image

      ports {
        container_port = 8080
      }

      resources {
        limits = {
          cpu    = "1000m"
          memory = "512Mi"
        }
      }
    }
  }

  lifecycle {
    ignore_changes = [
      template[0].containers[0].image,
      client,
      client_version,
    ]
  }

  depends_on = [google_project_service.enabled_apis]
}

# Public access HTTPS/WSS (Frontend + Voice BFF)
resource "google_cloud_run_v2_service_iam_member" "frontend_public" {
  project  = var.project_id
  location = var.region
  name     = google_cloud_run_v2_service.frontend.name
  role     = "roles/run.invoker"
  member   = "allUsers"
}

resource "google_cloud_run_v2_service_iam_member" "voice_bff_public" {
  project  = var.project_id
  location = var.region
  name     = google_cloud_run_v2_service.voice_bff.name
  role     = "roles/run.invoker"
  member   = "allUsers"
}