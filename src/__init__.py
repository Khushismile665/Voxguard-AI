"""Canonical `src` entry point bridging to the modular `backend/app` engine."""

import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
_BACKEND = _ROOT / "backend"
if str(_BACKEND) not in sys.path:
    sys.path.insert(0, str(_BACKEND))

from app.main import app, create_app  # noqa: E402
from app.services.ingestion import CallAuditPipeline, get_pipeline  # noqa: E402

__all__ = ["app", "create_app", "CallAuditPipeline", "get_pipeline"]
