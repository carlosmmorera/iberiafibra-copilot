"""Low-latency churn propensity and Next-Best-Offer (NBO) inference microservice.

Serves real-time retention scoring (<20 ms p95) for ``billing-mcp`` using a
LightGBM classifier loaded from MLflow Model Registry when configured, or a
deterministically calibrated synthetic Spanish Telco baseline model for local
and MVP deployments.

Note:
    Statutory compliance with Spanish Law 10/2025 (LSAC)—which prohibits
    commercial cross-selling during active outage or billing complaints—is
    enforced upstream in ``billing-mcp`` prior to invoking this endpoint.
"""

import logging
import os
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any, Final, Literal

import lightgbm as lgb
import mlflow
import numpy as np
from fastapi import FastAPI, HTTPException
from numpy.typing import NDArray
from pydantic import BaseModel, ConfigDict, Field
from sklearn.metrics import roc_auc_score

logger = logging.getLogger("iberiafibra.churn_ml")

HIGH_RISK_THRESHOLD: Final[float] = 0.65
MEDIUM_RISK_THRESHOLD: Final[float] = 0.40
DEFAULT_TENURE_MONTHS: Final[int] = 12
FEATURE_SCHEMA_VERSION: Final[str] = "telco-es-churn-v1"

RiskTier = Literal["HIGH", "MEDIUM", "LOW"]
ModelSource = Literal["mlflow_registry", "synthetic_baseline_lgbm"]


@dataclass(frozen=True)
class ModelBundle:
    """Container holding the active scoring model and readiness metadata."""

    predictor: Any
    source: ModelSource
    model_version: str
    validation_roc_auc: float | None


_MODEL_BUNDLE: ModelBundle | None = None


def _train_baseline_model() -> ModelBundle:
    """Train a deterministic LightGBM classifier on synthetic Spanish Telco data.

    Features:
        0. ``arpu``: Monthly Average Revenue Per User in EUR [25.0, 120.0].
        1. ``tenure_months``: Customer tenure in months [1, 60].
        2. ``incidents``: FTTH micro-outage incidents in the last 30 days [0, 5].
        3. ``returned_bills``: Returned direct-debit bills count [0, 3].
    """
    rng = np.random.default_rng(42)
    features: NDArray[np.float64] = rng.uniform(
        low=[25.0, 1.0, 0.0, 0.0],
        high=[120.0, 60.0, 5.0, 3.0],
        size=(2400, 4),
    )
    logits: NDArray[np.float64] = (
        -1.60
        + 0.75 * features[:, 2]
        + 0.90 * features[:, 3]
        - 0.015 * features[:, 0]
        - 0.020 * (features[:, 1] - float(DEFAULT_TENURE_MONTHS))
    )
    probabilities: NDArray[np.float64] = 1.0 / (1.0 + np.exp(-logits))
    labels: NDArray[np.int_] = (probabilities > 0.5).astype(np.int_)

    x_train, x_val = features[:2000], features[2000:]
    y_train, y_val = labels[:2000], labels[2000:]

    classifier = lgb.LGBMClassifier(
        n_estimators=40,
        max_depth=4,
        learning_rate=0.08,
        n_jobs=1,
        random_state=42,
        verbose=-1,
    )
    classifier.fit(x_train, y_train)

    val_preds = np.asarray(classifier.predict_proba(x_val), dtype=np.float64)[:, 1]
    val_auc = round(float(roc_auc_score(y_val, val_preds)), 4)

    return ModelBundle(
        predictor=classifier,
        source="synthetic_baseline_lgbm",
        model_version="baseline-lgbm-1.0.0",
        validation_roc_auc=val_auc,
    )


def _load_or_train_model() -> ModelBundle:
    """Load the registered MLflow production model or fall back to baseline LightGBM."""
    model_uri = os.getenv("CHURN_MLFLOW_MODEL_URI", "").strip()
    tracking_uri = os.getenv("MLFLOW_TRACKING_URI", "").strip()

    if model_uri:
        try:
            if tracking_uri:
                mlflow.set_tracking_uri(tracking_uri)
            registered_model = mlflow.pyfunc.load_model(model_uri)
            logger.info("Loaded churn model from MLflow Model Registry: %s", model_uri)
            return ModelBundle(
                predictor=registered_model,
                source="mlflow_registry",
                model_version=model_uri,
                validation_roc_auc=None,
            )
        except Exception as exc:
            logger.warning(
                "Failed to load MLflow model '%s' (%s); "
                "falling back to synthetic LightGBM baseline.",
                model_uri,
                type(exc).__name__,
            )

    bundle = _train_baseline_model()
    logger.info(
        "Initialized synthetic baseline LightGBM churn model (val_roc_auc=%.4f).",
        bundle.validation_roc_auc or 0.0,
    )
    return bundle


def _get_model_bundle() -> ModelBundle:
    """Return the initialized model bundle, training lazily if invoked outside lifespan."""
    global _MODEL_BUNDLE
    if _MODEL_BUNDLE is None:
        _MODEL_BUNDLE = _load_or_train_model()
    return _MODEL_BUNDLE


def _score_probability(bundle: ModelBundle, row: NDArray[np.float64]) -> float:
    """Extract positive-class churn probability from either LightGBM or MLflow PyFunc."""
    predictor = bundle.predictor
    if hasattr(predictor, "predict_proba"):
        raw = np.asarray(predictor.predict_proba(row), dtype=np.float64)
        prob = float(raw[0, 1])
    else:
        raw = np.asarray(predictor.predict(row), dtype=np.float64)
        prob = float(raw[0, 1]) if raw.ndim == 2 and raw.shape[1] >= 2 else float(raw.ravel()[0])
    return min(1.0, max(0.0, prob))


def _select_nbo_policy(probability: float) -> tuple[RiskTier, str, bool]:
    """Map churn propensity score to RBAC-aligned Spanish Telco retention offers."""
    if probability >= HIGH_RISK_THRESHOLD:
        return (
            "HIGH",
            "Retención Nivel 2: 30% dto 12 meses + Router WiFi 7 (requiere Supervisor)",
            True,
        )
    if probability >= MEDIUM_RISK_THRESHOLD:
        return (
            "MEDIUM",
            "Retención Nivel 1: 15 EUR abono cortesía + Bono 50 GB",
            False,
        )
    return (
        "LOW",
        "Fidelización estándar: revisión de tarifa anual",
        False,
    )


@asynccontextmanager
async def _lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Warm up the ML model during container startup so first inference meets <20 ms SLA."""
    global _MODEL_BUNDLE
    _MODEL_BUNDLE = _load_or_train_model()
    yield
    _MODEL_BUNDLE = None


app = FastAPI(
    title="IberiaFibra Churn & NBO ML Service",
    version="1.0.0",
    lifespan=_lifespan,
)


class ChurnFeatures(BaseModel):
    """Input feature vector for subscriber churn propensity scoring."""

    model_config = ConfigDict(extra="forbid")

    arpu: float = Field(..., ge=0.0, le=1000.0, description="Monthly ARPU in EUR")
    incidents: int = Field(..., ge=0, le=100, description="FTTH incidents in the last 30 days")
    returned_bills: int = Field(..., ge=0, le=24, description="Returned direct-debit bills count")
    tenure_months: int = Field(
        default=DEFAULT_TENURE_MONTHS,
        ge=0,
        le=360,
        description="Subscriber tenure in months",
    )


class ChurnPredictionResponse(BaseModel):
    """Structured churn probability and Next-Best-Offer recommendation."""

    status: Literal["OK_ML_MODEL"] = "OK_ML_MODEL"
    model_source: ModelSource
    model_version: str
    churn_probability: float = Field(..., ge=0.0, le=1.0)
    risk_tier: RiskTier
    nbo_offer: str
    requires_supervisor: bool
    inference_latency_ms: float = Field(..., ge=0.0)


@app.get("/healthz")
def healthz() -> dict[str, Any]:
    """Readiness and liveness probe for Cloud Run health checks."""
    bundle = _get_model_bundle()
    return {
        "status": "healthy",
        "feature_schema": FEATURE_SCHEMA_VERSION,
        "model_source": bundle.source,
        "model_version": bundle.model_version,
        "validation_roc_auc": bundle.validation_roc_auc,
    }


@app.post("/predict", response_model=ChurnPredictionResponse)
def predict_churn(feat: ChurnFeatures) -> ChurnPredictionResponse:
    """Compute churn probability and Next-Best-Offer in under 20 ms."""
    bundle = _get_model_bundle()
    feature_row: NDArray[np.float64] = np.array(
        [[feat.arpu, float(feat.tenure_months), float(feat.incidents), float(feat.returned_bills)]],
        dtype=np.float64,
    )

    started_ns = time.perf_counter_ns()
    try:
        probability = _score_probability(bundle, feature_row)
    except Exception as exc:
        logger.exception("Churn model inference failed.")
        raise HTTPException(
            status_code=500,
            detail=f"Model inference error ({type(exc).__name__}).",
        ) from exc
    elapsed_ms = round((time.perf_counter_ns() - started_ns) / 1_000_000.0, 3)

    risk_tier, offer, requires_supervisor = _select_nbo_policy(probability)
    return ChurnPredictionResponse(
        model_source=bundle.source,
        model_version=bundle.model_version,
        churn_probability=round(probability, 3),
        risk_tier=risk_tier,
        nbo_offer=offer,
        requires_supervisor=requires_supervisor,
        inference_latency_ms=elapsed_ms,
    )
