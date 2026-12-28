"""Evidence bundle limits — pure constants, no DB / framework imports.

The SQLModel at shared/models/evidence_bundle.py re-exports these, and
the service at shared/services/evidence_bundle/service.py imports
directly from here so it stays testable without a sqlmodel/sqlalchemy
runtime present.
"""

from __future__ import annotations

MAX_HAR_BYTES: int = 50 * 1024 * 1024  # 50 MB
MAX_SCREENSHOT_BYTES: int = 10 * 1024 * 1024  # 10 MB each
MAX_SCREENSHOTS: int = 50
MAX_META_BYTES: int = 16 * 1024
MAX_LABEL_LEN: int = 100
MAX_NOTE_LEN: int = 500
MAX_RUN_ID_LEN: int = 100

STORAGE_SUBDIR: str = "evidence"
