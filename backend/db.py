"""Persistance SQLite : sessions d'auth, conversations, messages, audit, cibles autorisées."""
from __future__ import annotations

import json
import sqlite3
import time
import uuid
from contextlib import contextmanager
from typing import Any, Iterator

from .config import get_settings

SCHEMA = """
CREATE TABLE IF NOT EXISTS auth_sessions (
    token_hash TEXT PRIMARY KEY,
    username   TEXT NOT NULL,
    created_at REAL NOT NULL,
    expires_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS conversations (
    id         TEXT PRIMARY KEY,
    title      TEXT NOT NULL,
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS messages (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
    role            TEXT NOT NULL,
    content         TEXT NOT NULL,          -- blocs de contenu au format API (JSON)
    created_at      REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_log (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    ts              REAL NOT NULL,
    actor           TEXT NOT NULL,
    event           TEXT NOT NULL,
    detail          TEXT NOT NULL,
    conversation_id TEXT
);
CREATE TABLE IF NOT EXISTS authorized_targets (
    target       TEXT PRIMARY KEY,
    confirmed_by TEXT NOT NULL,
    confirmed_at REAL NOT NULL,
    statement    TEXT NOT NULL
);
"""


@contextmanager
def connect() -> Iterator[sqlite3.Connection]:
    path = get_settings().db_path
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db() -> None:
    with connect() as conn:
        conn.executescript(SCHEMA)


# --- conversations -----------------------------------------------------------

def create_conversation(title: str) -> str:
    cid = uuid.uuid4().hex
    with connect() as conn:
        conn.execute(
            "INSERT INTO conversations (id, title, created_at) VALUES (?, ?, ?)",
            (cid, title[:80] or "session", time.time()),
        )
    return cid


def conversation_exists(cid: str) -> bool:
    with connect() as conn:
        return conn.execute("SELECT 1 FROM conversations WHERE id = ?", (cid,)).fetchone() is not None


def list_conversations() -> list[dict[str, Any]]:
    with connect() as conn:
        rows = conn.execute(
            "SELECT id, title, created_at FROM conversations ORDER BY created_at DESC LIMIT 100"
        ).fetchall()
    return [dict(r) for r in rows]


def delete_conversation(cid: str) -> None:
    with connect() as conn:
        conn.execute("DELETE FROM conversations WHERE id = ?", (cid,))


def add_message(cid: str, role: str, content: list[dict[str, Any]]) -> None:
    with connect() as conn:
        conn.execute(
            "INSERT INTO messages (conversation_id, role, content, created_at) VALUES (?, ?, ?, ?)",
            (cid, role, json.dumps(content, ensure_ascii=False), time.time()),
        )


def load_messages(cid: str) -> list[dict[str, Any]]:
    """Historique au format attendu par l'API Messages."""
    with connect() as conn:
        rows = conn.execute(
            "SELECT role, content FROM messages WHERE conversation_id = ? ORDER BY id", (cid,)
        ).fetchall()
    return [{"role": r["role"], "content": json.loads(r["content"])} for r in rows]


# --- cibles autorisées (garde-fou : scans actifs) ------------------------------

def add_target(target: str, confirmed_by: str, statement: str) -> None:
    with connect() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO authorized_targets (target, confirmed_by, confirmed_at, statement) "
            "VALUES (?, ?, ?, ?)",
            (target, confirmed_by, time.time(), statement),
        )


def remove_target(target: str) -> None:
    with connect() as conn:
        conn.execute("DELETE FROM authorized_targets WHERE target = ?", (target,))


def is_target_authorized(target: str) -> bool:
    with connect() as conn:
        return conn.execute(
            "SELECT 1 FROM authorized_targets WHERE target = ?", (target,)
        ).fetchone() is not None


def list_targets() -> list[dict[str, Any]]:
    with connect() as conn:
        rows = conn.execute(
            "SELECT target, confirmed_by, confirmed_at FROM authorized_targets ORDER BY confirmed_at DESC"
        ).fetchall()
    return [dict(r) for r in rows]
