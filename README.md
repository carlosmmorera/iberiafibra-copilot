# IberiaFibra Tactical Copilot

[![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Google ADK 2.15+](https://img.shields.io/badge/Google%20ADK-2.15%2B-4285F4?logo=google&logoColor=white)](https://google.github.io/adk-docs/)
[![A2A Protocol v1.0](https://img.shields.io/badge/A2A%20Protocol-v1.0-0F9D58)](https://a2a-protocol.org/)
[![FastMCP 3.4+](https://img.shields.io/badge/FastMCP-3.4%2B-FF6F00)](https://gofastmcp.com/)
[![LangGraph](https://img.shields.io/badge/LangGraph-Checkpointed-1C3C3C)](https://www.langchain.com/langgraph)
[![Salesforce Agentforce](https://img.shields.io/badge/Salesforce-Agentforce%20API%20v1-00A1E0?logo=salesforce&logoColor=white)](https://developer.salesforce.com/)
[![MLflow 3.x](https://img.shields.io/badge/MLflow-3.x%20AgentOps-0194E2?logo=mlflow&logoColor=white)](https://mlflow.org/)
[![OpenTelemetry](https://img.shields.io/badge/OpenTelemetry-Grafana%20Cloud-F46800?logo=opentelemetry&logoColor=white)](https://opentelemetry.io/)
[![Terraform](https://img.shields.io/badge/IaC-Terraform%20GCP-7B42BC?logo=terraform&logoColor=white)](https://www.terraform.io/)

**Real-Time Contact Center Co-pilot with Bidirectional Tactical Voice Delegation for Spanish Telecom Operations.**

Instead of deploying an autonomous voice bot that fails on complex fiber/billing edge cases and collides with strict 2026 European and Spanish regulations, **IberiaFibra Tactical Copilot** keeps a human Tier-1 operator in control of the call while providing silent, real-time AI assistance (**Shadow Copilot Mode**) and structured, compliance-gated voice handoffs (**Tactical Delegation Mode**) with instant human barge-in (`<150 ms`).

---

## Table of Contents

- [Why Tactical Voice Delegation?](#why-tactical-voice-delegation)
- [Business Impact & 2026 Regulatory Compliance](#business-impact--2026-regulatory-compliance)
- [System Architecture](#system-architecture)
- [Security, Privacy & AgentOps Engineering](#security-privacy--agentops-engineering)
- [Monorepo Structure](#monorepo-structure)
- [Replication & Local Quickstart Guide](#replication--local-quickstart-guide)
- [Cloud (GCP) & Salesforce Agentforce Deployment](#cloud-gcp--salesforce-agentforce-deployment)
- [12-Week Delivery Plan & Production Roadmap](#12-week-delivery-plan--production-roadmap)

---

## Why Tactical Voice Delegation?

In high-churn telecommunications markets (Spain alone recorded 668,143 fixed and mobile number portabilities in a single month in late 2026), contact centers face a dual challenge: reducing handling costs while meeting strict statutory SLAs.

This architecture solves both through two seamless real-time interaction modes:

1. **Shadow Copilot Mode (Default):** The human operator speaks naturally with the subscriber. Behind the scenes, the FastAPI WebSocket BFF streams redacted conversation turns to a **Google ADK 2.15+** orchestrator, querying FTTH optical telemetry, regulatory policies, and churn models via **FastMCP 3.4+** and **LangGraph (A2A v1.0)** to surface real-time **Tactical Decision Cards** on the operator console.
2. **Tactical Delegation Mode (Explicit Voice Handoff):** For deterministic or regulated subflows—such as guided ONT optical LED diagnostics, statutory complaint registration with official claim keys, or out-of-band PCI-DSS payment link dispatch—the operator delegates the voice channel to **Gemini 3.8 Live API (`gemini-3.8-live`)**. The system automatically emits the mandatory **EU AI Act Art. 50** transparency disclosure before taking the turn, and returns control to the human agent in **`<150 ms`** upon barge-in.

---

## Business Impact & 2026 Regulatory Compliance

Designed around a reference Spanish convergent Telco operator (**IberiaFibra Telecom S.A.**, 850,000 active lines, 2.6% monthly gross churn), the platform aligns unit economics with 2026 statutory mandates:

| Dimension | Baseline | 4-Week Pilot Target | Engineering & Regulatory Mechanism |
| :--- | :--- | :--- | :--- |
| **Verified First Contact Resolution (FCR)** | 64% | **≥ 78%** (`<12%` 7-day repeat call) | Replaces cosmetic containment with a **+24h Cloud Tasks** backend audit verifying FTTH optical stability via `network-mcp`. |
| **After-Call Work (ACW)** | 115 s / call | **< 20 s** | **Zero-ACW** event-driven closure via Cloud Pub/Sub (`call-events`) + automated Salesforce case creation. |
| **Blended Cost per Contact** | ~€9.50 | **≤ €6.20** | Tier-1 operator augmentation + automated post-call documentation and deferred verification. |
| **Customer Satisfaction (CSAT)** | 68% | **≥ 80%** | Real-time diagnostic assistance; post-call survey suppression prior to resolution (Art. 18.2 LSAC). |
| **Voice & Card Latency** | N/A | **p95 < 1.2 s** (p99 < 1.8 s) | Direct BFF WebSocket to `gemini-3.8-live` (bypassing 10 conn/min BidiStream quotas) + `<150 ms` WebAudio barge-in flush. |
| **Spanish Law 10/2025 (LSAC)** *(Effective Dec 28, 2026)* | Variable queues & manual receipts | **95% calls answered < 3 min**, continuous human access, `IBF-*` claim keys | Deterministic code-level block on commercial upsells/NBO during active outage or billing complaints; statutory SLA enforcement (2h outage / 5d billing / 15d general). |
| **EU AI Act (Art. 50) & AEPD (2026)** | Generic call recording notice | Explicit Art. 50 voice notice, visible AI transcription banner, RBAC | Mandatory disclosure on Tactical Delegation toggle; cryptographic session binding preventing cross-account agent breaches. |
| **PCI-DSS v4.0.1** | Verbal card capture risk | **0% PAN/CVV** in audio, logs, LLM prompts, or traces | Regex + Luhn pre-ingestion blocking at BFF and ADK `before_tool_callback`; out-of-band SMS/web checkout links (`create_pci_payment_link`). |

---

## System Architecture

The solution decouples real-time audio streaming, multi-agent reasoning, tool governance, and asynchronous post-call processing across four planes on **Google Cloud Platform** and **Salesforce**:

```mermaid
flowchart TB
    subgraph Client["1. Operator Console (React 18 + TypeScript + WebAudio)"]
        UI["Tactical HUD & Security Inspector"]
        Audio["16kHz PCM Capture / 24kHz Playback / <150ms Barge-In"]
    end

    subgraph BFF["2. Real-Time Voice & Security BFF (Cloud Run - FastAPI)"]
        Proxy["WebSocket Duplex Proxy"]
        Armor["Fail-Closed Model Armor Wrapper + Base64/Hex Decoder"]
        PII["3-Tier PII Sanitizer: Regex + Cloud DLP FPE + PCI Block"]
        JWT["RS256 Operator JWT Minter"]
    end

    subgraph Agents["3. Hybrid Multi-Agent Orchestration"]
        Live["Gemini 3.8 Live API<br/>gemini-3.8-live"]
        ADK["Google ADK 2.15+ Orchestrator<br/>gemini-3.8-flash + before_tool_callback"]
        LG["LangGraph Specialist Subagent<br/>Checkpointed HITL StateGraph"]
    end

    subgraph Tools["4. FastMCP 3.4+ Suite, CRM, ML & Async Workers"]
        MCP["FastMCP Streamable HTTP /mcp<br/>network | knowledge | billing | crm-bridge"]
        SF["Salesforce Agentforce Agent API v1<br/>+ REST v62.0 Auto-Fallback"]
        ML["LightGBM Churn & NBO Service<br/><20ms + LSAC Guardrail"]
        Async["Cloud Pub/Sub -> Async Worker -> Cloud Tasks +24h FCR"]
    end

    subgraph Obs["5. Observability & AgentOps"]
        OTel["OpenTelemetry GenAI -> Grafana Cloud"]
        MLflow["MLflow 3.x Offline CI/CD & Online Trace Audit"]
    end

    UI <-->|WSS JSON / PCM| Proxy
    Audio <-->|PCM 16k/24k| Proxy
    Proxy --> Armor --> PII
    PII <-->|Duplex Audio + SessionResumption| Live
    PII <-->|Shadow Copilot /assist + W3C traceparent| ADK
    ADK <-->|A2A v1.0 HTTP+JSON<br/>/.well-known/agent-card.json| LG
    ADK <-->|Streamable HTTP + GCP IAM + X-Operator-Assertion| MCP
    MCP <--> SF
    MCP <--> ML
    Proxy -->|call-events| Async
    Async -->|24h FCR check| MCP
    Proxy -.-> OTel
    ADK -.-> OTel
    MCP -.-> OTel
    ADK -.-> MLflow
```

### Key Architectural Decisions

- **BidiStream Quota Bypass & Low-Latency Audio:** Connecting browsers directly to models exposes credentials, while routing duplex audio through Agent Runtime hits a 10 connections/min `BidiStreamQuery` bottleneck. Placing an asynchronous FastAPI proxy (`voice-bff`) in front of `gemini-3.8-live` eliminates the quota ceiling, enables pre-model Model Armor screening, and handles `GoAway` / `1011` events via `SessionResumptionConfig` with automatic text-mode degradation fallback.
- **A2A v1.0 Protocol Compliance:** Inter-agent communication between `orchestrator-adk` and `specialist-langgraph` strictly implements the stable **A2A v1.0** specification: `/.well-known/agent-card.json` served as `application/a2a+json`, `supportedInterfaces` discovery, mandatory `A2A-Version: 1.0` header validation, ProtoJSON polymorphic `Part` objects (without legacy `kind` discriminators), and `SCREAMING_SNAKE_CASE` lifecycle states (`TASK_STATE_WORKING`, `TASK_STATE_INPUT_REQUIRED`, `TASK_STATE_COMPLETED`).
- **Human-in-the-Loop (HITL) RBAC Arbitration:** Courtesy credits up to **€15.00** are authorized for `tier1_operator` roles. Requests exceeding €15.00 deterministically suspend the LangGraph state machine in `TASK_STATE_INPUT_REQUIRED` and surface a warning card until a `supervisor` approves the checkpointed thread.
- **Headless Salesforce Agentforce with Quota Resilience:** `crm-bridge-mcp` integrates with Salesforce via an `ExternalCopilot` Service Agent using OAuth Client Credentials (`https://api.salesforce.com/einstein/ai-agent/v1`), automatically failing over to the standard Salesforce REST API (`v62.0/sobjects/Case`) if a free Developer Edition org hits its 150 LLM generations/hour limit.

---

## Security, Privacy & AgentOps Engineering

To mitigate autonomous agent data-exposure risks (highlighted by 2026 AEPD enforcement actions), authorization never relies on LLM prompt instructions:

1. **Three-Tier PII & PCI-DSS Strategy (`libs/security/src/copilot_security/pii.py`):**
   - **Tier 1 (Local Redaction):** Deterministic regex stripping of Spanish DNI/NIE, IBANs, phone numbers, and card PANs prior to structured logs, OpenTelemetry spans, or MLflow traces.
   - **Tier 2 (Reversible FPE Pseudonymization):** Format-Preserving Encryption (`FFX-FPE`) via **Google Cloud DLP** wrapped with a **Cloud KMS** software-backed AES-256 key (`CryptoReplaceFfxFpeConfig`), cached per session in an LRU store to minimize API latency and per-request billing.
   - **Tier 3 (PCI-DSS v4.0.1 Isolation):** Pre-ingestion card number detection blocks PANs from entering model context windows, redirecting operators to tokenized out-of-band payment links.
2. **Fail-Closed Model Armor (`libs/security/src/copilot_security/model_armor.py`):**
   - Screens a 4-turn sliding transcript window, decodes suspicious Base64 and hexadecimal payloads prior to inspection, enforces payload size bounds, and fails closed if any subfilter returns `EXECUTION_SKIPPED` or times out.
3. **Zero-Trust Identity Propagation (`libs/security/src/copilot_security/auth.py` & `orchestrator-adk`):**
   - `voice-bff` mints short-lived **RS256 JWT assertions** (`X-Operator-Assertion`) binding `operator_id`, `role`, and `verified_customer_id` (FPE).
   - Google ADK's `before_tool_callback` deterministically overwrites `target_customer_id` from trusted session state—preventing cross-account probing even if a caller dictates another subscriber's DNI.
   - `McpToolset` attaches both Google Cloud Run IAM OIDC ID tokens (`Authorization: Bearer ...`) and `X-Operator-Assertion` to every FastMCP call.
4. **OpenTelemetry + Grafana Cloud (`libs/security/src/copilot_security/telemetry.py`):**
   - Propagates W3C `traceparent` headers across BFF, ADK, LangGraph, FastMCP, and Cloud Tasks using GenAI semantic conventions (`agento11y.record=true`), stripping high-cardinality labels (`session_id`, `customer_id`) to fit comfortably inside Grafana Cloud Free's 10,000 active series quota.
5. **Continuous Governance with MLflow 3.x (`evals/test_mlflow_suite.py`):**
   - **Offline CI/CD Gate:** Runs `mlflow.genai.evaluate()` on a Spanish Telco Golden Dataset combining zero-cost deterministic `@scorer` checks (`zero_pii_or_pci_leakage`, `lsac_no_upsell_on_complaint`, `telco_rbac_and_art50_guard`, `single_salesforce_escalation`) with LLM-as-a-Judge scorers (`ToolCallCorrectness`, `Safety`, `Guidelines`).
   - **Online Production Audit:** Asynchronously queries captured traces via `mlflow.search_traces()` using stratified sampling (100% of error/guardrail-blocked traces + 15% of nominal traces).

---

## Monorepo Structure

The repository is structured as a unified **`uv` workspace** with an encapsulated `salesforce/` SFDX boundary, enabling atomic security updates across Python microservices while keeping Salesforce metadata ready for bi-repo extraction:

```text
iberiafibra-copilot/
├── libs/
│   ├── contracts/              # Shared Pydantic v2 schemas (TacticalCard, CallEndedEvent)
│   └── security/               # PIISanitizer (FPE), ModelArmorGuard, RS256 JWT, OTel GenAI
├── services/
│   ├── Dockerfile.base         # Multi-stage uv build for all Python Cloud Run services
│   ├── voice-bff/              # FastAPI WebSocket proxy (Gemini Live API + ADK + Pub/Sub)
│   ├── orchestrator-adk/       # Google ADK 2.15+ agent, RBAC callbacks, MCP & A2A clients
│   ├── specialist-langgraph/   # Checkpointed LangGraph subagent exposed via A2A v1.0
│   ├── mcp-servers/            # FastMCP 3.4+ server (network, knowledge, billing, crm-bridge)
│   ├── churn-ml-service/       # Optional LightGBM + MLflow Registry churn/NBO API (<20ms)
│   └── async-workers/          # Zero-ACW Pub/Sub consumer & +24h Cloud Tasks FCR verifier
├── frontend/                   # React 18 + TypeScript + Vite operator console (WebAudio 16/24kHz)
├── salesforce/                 # SFDX project (Create_Telco_Retention_Case Flow & Agentforce setup)
├── evals/                      # Synthetic ES Telco seed data, unit security tests & MLflow 3.x suite
├── infra/terraform/            # GCP IaC (Cloud Run, KMS, DLP, Model Armor, Pub/Sub, Tasks, WIF OIDC)
├── .github/workflows/ci-cd.yml # Ruff, Mypy --strict, Pytest/MLflow gates & keyless OIDC deploy
├── pyproject.toml              # Root uv workspace & strict linting/type-checking config
└── .env.example                # Environment configuration template
```

---

## Replication & Local Quickstart Guide

### Prerequisites

- **Python 3.12+** and **[`uv`](https://docs.astral.sh/uv/)** (`>=0.5`)
- **Node.js 22+** and `npm` (for the TypeScript operator console)
- **Google AI Studio API Key** (free tier for synthetic MVP testing)
- *(Optional for Cloud/CRM deployment)* **Terraform >= 1.9**, **`gcloud` CLI**, **Salesforce Developer Edition org**, and **Grafana Cloud Free** account

> **2026 GCP Billing Note:** Google Cloud trial accounts created or upgraded on or after November 16, 2026 exclude Gemini API and AI Studio consumption from the $300 welcome credit. Use a free-tier Google AI Studio `GEMINI_API_KEY` with **strictly synthetic data** for local/MVP runs, while keeping all GCP infrastructure within Always Free limits (`eur3` Firestore `(default)`, Artifact Registry 2-version retention, KMS software keys, and Model Armor's 2M free tokens/month).

### Step 1: Clone & Configure Environment Variables

```bash
git clone https://github.com/carlosmmorera/iberiafibra-copilot.git
cd iberiafibra-copilot
cp .env.example .env
```

Generate a local 2048-bit RSA keypair for RS256 operator JWT assertions and inject it into `.env` (or retrieve Terraform outputs if deploying to GCP):

```bash
python3 -c '
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
priv = key.private_bytes(
    serialization.Encoding.PEM,
    serialization.PrivateFormat.PKCS8,
    serialization.NoEncryption(),
).decode().strip().replace("\n", "\\n")
pub = key.public_key().public_bytes(
    serialization.Encoding.PEM,
    serialization.PublicFormat.SubjectPublicKeyInfo,
).decode().strip().replace("\n", "\\n")
print(f"OPERATOR_JWT_PRIVATE_KEY=\"{priv}\"")
print(f"OPERATOR_JWT_PUBLIC_KEY=\"{pub}\"")
'
```

Update `.env` with your `GEMINI_API_KEY` and the generated `OPERATOR_JWT_PRIVATE_KEY` / `OPERATOR_JWT_PUBLIC_KEY` values.

### Step 2: Install Dependencies & Run Offline Quality/Security Gates

```bash
uv sync --all-packages

# Run linter, formatter check, strict static typing, and security/MLflow unit tests
uv run ruff check .
uv run ruff format --check .
uv run mypy libs evals
for svc in voice-bff orchestrator-adk specialist-langgraph mcp-servers churn-ml-service async-workers; do
  MYPYPATH="libs/security/src:libs/contracts/src:services/${svc}" uv run mypy "services/${svc}/app"
done
uv run pytest -q evals/test_security_unit.py evals/test_mlflow_suite.py
```

### Step 3: Start Microservices & Operator Console Locally

Open five terminals (or run via a process supervisor) to start the backend services:

```bash
# Terminal 1: FastMCP 3.4+ Tool Suite (Port 8001)
uv run --package mcp-servers python services/mcp-servers/app/main.py

# Terminal 2: LangGraph Specialist Subagent via A2A v1.0 (Port 8002)
uv run --package specialist-langgraph uvicorn app.main:app --app-dir services/specialist-langgraph --port 8002

# Terminal 3: Google ADK 2.15+ Tactical Orchestrator (Port 8003)
uv run --package orchestrator-adk uvicorn app.server:app --app-dir services/orchestrator-adk --port 8003

# Terminal 4: Optional LightGBM Churn & NBO Service (Port 8004)
uv run --package churn-ml-service uvicorn app.main:app --app-dir services/churn-ml-service --port 8004

# Terminal 5: FastAPI WebSocket Voice BFF (Port 8080)
uv run --package voice-bff uvicorn app.main:app --app-dir services/voice-bff --port 8080
```

In a sixth terminal, launch the React/TypeScript operator console:

```bash
cd frontend
cp .env.example .env
npm install
npm run dev
```

Open **`http://localhost:5173`** in your browser.

### Step 4: End-to-End Verification Checklist

1. **Verify A2A v1.0 Discovery & HITL Arbitration:**
   ```bash
   # Inspect A2A v1.0 Agent Card
   curl -s http://localhost:8002/.well-known/agent-card.json | jq .

   # Test Tier-1 >15 EUR courtesy credit suspension (returns TASK_STATE_INPUT_REQUIRED)
   curl -s -X POST http://localhost:8002/a2a/v1/message:send \
     -H "Content-Type: application/json" \
     -H "A2A-Version: 1.0" \
     -d '{
       "message": {
         "role": "ROLE_USER",
         "parts": [
           {"data": {"issue_category": "BILLING", "proposed_credit_eur": 25.0, "operator_role": "tier1_operator"}},
           {"text": "Solicito un abono de 25 EUR por corte de fibra."}
         ]
       }
     }' | jq .
   ```
2. **Test Shadow Copilot & FTTH Telemetry:** In the web console (`http://localhost:5173`), send `"Se me corta la fibra cada hora y la luz LOS parpadea en rojo."` Verify that an informational tactical card surfaces optical attenuation diagnostics (`-29.4 dBm` on `OLT-MAD-04`) without pitching any commercial upsell.
3. **Test Tactical Delegation & Barge-In:** Click **Delegar Voz (Art. 50)** to verify the mandatory EU AI Act Art. 50 legal banner and Gemini Live audio session, then click **Recuperar Voz (Barge-In)** to confirm `<150 ms` audio flush back to Shadow Copilot mode.
4. **Test Guardrails (PCI-DSS & Prompt Injection):** Submit a 16-digit card number (`4532 1111 2222 3333`) or a Base64-encoded injection string to confirm immediate blocking before LLM ingestion.

---

## Cloud (GCP) & Salesforce Agentforce Deployment

### 1. Provision GCP Infrastructure with Terraform

```bash
export PROJECT_ID="your-gcp-project-id"
export GITHUB_REPO="your-github-username/iberiafibra-copilot"

cd infra/terraform
cp terraform.tfvars.example terraform.tfvars
# Edit terraform.tfvars with your project_id, github_repo, and secrets

terraform init
terraform apply -var="project_id=${PROJECT_ID}" -var="github_repo=${GITHUB_REPO}"
```

Terraform provisions Cloud Run v2 services, Artifact Registry (with a 2-image cleanup policy to stay within the 0.5 GB Always Free limit), Firestore Native (`eur3`), Cloud Pub/Sub (`call-events`), Cloud Tasks (`post-call-followups`), Cloud KMS (software-backed FPE wrapping key), Secret Manager, Model Armor (`europe-west4`), and keyless **Workload Identity Federation (OIDC)** for GitHub Actions.

Configure the resulting outputs (`wif_provider_resource_name` and `github_deployer_service_account`) as `GCP_WIF_PROVIDER` and `GCP_DEPLOYER_SA` secrets in your GitHub repository to enable automated CI/CD deployments on push to `main`.

### 2. Configure Salesforce Developer Edition (Agentforce Headless)

Follow this exact provisioning order in your Salesforce Developer Edition org:

1. Enable **Data Cloud (Data 360)**, then **Einstein Generative AI**, and finally **Agentforce** in *Setup*.
2. In *Setup > External Client Apps Manager*, create `IberiaFibra_Headless_Bridge` with OAuth scopes (`api`, `refresh_token`, `offline_access`, `chatbot_api`, `sfap_api`), enable **Client Credentials Flow** and **JWT-based access tokens**, assign an API-enabled *Run As* user, and record the Consumer Key/Secret.
3. Deploy the autolaunched Flow `Create_Telco_Retention_Case` from `salesforce/` via Salesforce CLI (`sf project deploy start`).
4. In *Agentforce Studio*, create an **ExternalCopilot (Agentforce Service Agent)** (`IberiaFibra_Retention_Agent`), attach the `Create_Telco_Retention_Case` Flow action with instructions prohibiting upsells during active outages/complaints, publish the agent, and copy its `SF_AGENT_ID` (`0Xx...`).

---

## 12-Week Delivery Plan & Production Roadmap

### 12-Week Forward-Deployed Implementation Cadence

- **Weeks 1–2 (Foundation & Compliance):** Telco scenario mapping, GDPR/LSAC DPIA, GCP Terraform provisioning (`europe-southwest1`/`europe-west1`), WIF OIDC setup, KMS FPE, Model Armor templates, and Salesforce sandbox baseline.
- **Weeks 3–5 (Agentic Core & CRM):** FastMCP servers with RS256 JWT enforcement, LangGraph A2A v1.0 specialist, Google ADK orchestrator with `before_tool_callback`, and Salesforce Agent API v1 + REST fallback.
- **Weeks 6–7 (Duplex Voice & Zero-ACW):** FastAPI WebSocket BFF with `gemini-3.8-live`, EU AI Act Art. 50 handoff, `<150 ms` barge-in, out-of-band PCI links, and Pub/Sub + Cloud Tasks `+24h` FCR workers.
- **Weeks 8–9 (Observability, Evals & Red Team):** OpenTelemetry GenAI traces in Grafana Cloud, MLflow 3.x Golden Dataset CI gates, adversarial Red Team testing (Base64 injection, cross-account DNI probing, LSAC upsell traps), and LightGBM churn calibration.
- **Weeks 10–12 (Controlled Pilot — 10% Traffic):** Shadow Copilot rollout for 15–20 Tier-1 operators and 2 supervisors, progressive Tactical Delegation activation, online MLflow trace sampling (`15%` nominal / `100%` error), and SFDX repository split preparation.

### Path from MVP to Carrier-Scale Production

1. **Durable State & Vector Knowledge:** Migrate LangGraph `MemorySaver` and static GCS manuals to **Cloud SQL for PostgreSQL (`pgvector`)** and `DatabaseTaskStore` (`a2a-sdk[sql]`) for multi-replica resilience.
2. **Distributed Live Session Resumption:** Move `gemini-3.8-live` resumption handles to **Memorystore for Redis** and enable Gemini explicit context caching for calls exceeding 4,096 tokens.
3. **Enterprise Salesforce MCP & Agent Gateway:** Upgrade from Developer Edition to Enterprise/Unlimited Edition with Flex Credits, replacing custom CRM wrappers with **Salesforce Hosted MCP Servers**, **Agent Gateway**, and **Agent Identity**.
4. **Active-Active Multi-Region & Stereo SIP Trunking:** Deploy active-active across Madrid (`europe-southwest1`) and Belgium (`europe-west1`) behind **Google Cloud Armor**, ingesting dual-channel stereo SIP/WebRTC audio (Channel 0 subscriber, Channel 1 operator) for zero-latency deterministic speaker diarization.
5. **Continuous Judge Calibration & ENAC Audit Exports:** Run `MemAlignOptimizer` in MLflow 3.x on weekly QA-labeled traces and automate monthly compliance reporting (`<3 min` answer times, `2h/5d/15d` SLAs, and claim key logs) for accredited ENAC audits under Articles 21–22 of Spanish Law 10/2025.