"""ASGI entrypoint alias for Cloud Run deployment consistency."""

from app.server import app

__all__ = ["app"]
