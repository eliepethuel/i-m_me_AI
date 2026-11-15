"""Journal d'audit : chaque action sensible est horodatée et écrite en base (append-only côté appli)."""
from __future__ import annotations

import json
import time
from typing import Any

from . import db

_MAX_FIELD = 600


def _clip(value: Any) -> Any:
    """Évite de stocker des charges entières (logs, code) : on garde un extrait."""
    if isinstance(value, str) and len(value) > _MAX_FIELD:
        return value[:_MAX_FIELD] + f"… [{len(value)} caractères]"
    if isinstance(value, dict):
        return {k: _clip(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_clip(v) for v in value[:20]]
    return value


def log(event: str, actor: str, detail: dict[str, Any] | None = None,
        conversation_id: str | None = None) -> None:
    with db.connect() as conn:
        conn.execute(
            "INSERT INTO audit_log (ts, actor, event, detail, conversation_id) VALUES (?, ?, ?, ?, ?)",
            (time.time(), actor, event,
             json.dumps(_clip(detail or {}), ensure_ascii=False, default=str), conversation_id),
        )


def recent(limit: int = 100) -> list[dict[str, Any]]:
    with db.connect() as conn:
        rows = conn.execute(
            "SELECT id, ts, actor, event, detail, conversation_id FROM audit_log ORDER BY id DESC LIMIT ?",
            (max(1, min(limit, 500)),),
        ).fetchall()
    return [{**dict(r), "detail": json.loads(r["detail"])} for r in rows]
